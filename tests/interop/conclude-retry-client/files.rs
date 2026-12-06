// SPDX-License-Identifier: MIT OR Apache-2.0
// Test-only definite-length file services on the independent ISO/MMS transport.
use super::{ClientError, TlsConfigBuilder, TlsConnector};
use iec61850_mms::{
    ErrorClass,
    mms::{
        client::MmsConnection,
        pdu::{MmsPdu, decode_confirmed_error_inner},
    },
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn tlv(tag: u16, v: &[u8]) -> Vec<u8> {
    let mut b = if tag > 255 {
        tag.to_be_bytes().to_vec()
    } else {
        vec![tag as u8]
    };
    if v.len() < 128 {
        b.push(v.len() as u8)
    } else {
        b.push(0x82);
        b.extend(u16::try_from(v.len()).unwrap().to_be_bytes());
    }
    b.extend(v);
    b
}
fn take<'a>(s: &mut &'a [u8], tag: u16) -> &'a [u8] {
    let prefix = tlv(tag, &[]);
    let b = s
        .strip_prefix(&prefix[..prefix.len() - 1])
        .expect("wrong field tag");
    let mut n = b[0] as usize;
    let mut i = 1;
    if n >= 128 {
        let width = n - 128;
        assert!((1..=4).contains(&width));
        n = 0;
        for _ in 0..width {
            n = n * 256 + b[i] as usize;
            i += 1;
        }
    }
    let (v, rest) = b[i..].split_at(n);
    *s = rest;
    v
}
fn path(tag: u16, name: &str) -> Vec<u8> {
    tlv(tag, &tlv(0x19, name.as_bytes()))
}
fn open(name: &str) -> Vec<u8> {
    tlv(0xbf48, &[path(0xa0, name), tlv(0x81, &[0])].concat())
}
fn obtain(source: &str, dest: &str) -> Vec<u8> {
    tlv(0xbf2e, &[path(0xa1, source), path(0xa2, dest)].concat())
}
struct Peer {
    c: MmsConnection,
    id: u8,
}
impl Peer {
    async fn connect(port: u16, role: &str) -> Result<Self> {
        let cfg = TlsConfigBuilder::new()
            .add_ca_pem_file("root.crt")?
            .with_cert_pem_file(&format!("{role}.crt"), &format!("{role}.key"))?;
        let mut c = MmsConnection::new();
        c.connect_tls(
            ([127, 0, 0, 1], port).into(),
            &TlsConnector::new(cfg.build_client()?),
            "server".try_into()?,
        )
        .await?;
        Ok(Self { c, id: 0 })
    }
    async fn request(&mut self, service: Vec<u8>) -> Result<()> {
        self.id += 1;
        self.c
            .send_mms_pdu(&MmsPdu::ConfirmedRequest(
                [tlv(2, &[self.id]), service].concat().into(),
            ))
            .await?;
        Ok(())
    }
    fn result(&self, p: MmsPdu, error: Option<u8>) -> Result<Vec<u8>> {
        match p {
            MmsPdu::ConfirmedError(b) => {
                let (id, e) = decode_confirmed_error_inner(&b)?;
                assert_eq!(id, u32::from(self.id));
                assert_eq!(Some(e.error_class), error.map(ErrorClass::File));
                Ok(vec![])
            }
            MmsPdu::ConfirmedResponse(b) => {
                assert!(error.is_none(), "unexpected success");
                let mut s = &b[..];
                assert_eq!(take(&mut s, 2), [self.id]);
                Ok(s.to_vec())
            }
            _ => panic!("unexpected response"),
        }
    }
    async fn call(&mut self, service: Vec<u8>, error: Option<u8>) -> Result<Vec<u8>> {
        self.request(service).await?;
        let p = self.c.recv_mms_pdu().await?;
        self.result(p, error)
    }
    async fn upload(&mut self, large: bool) -> Result<()> {
        let (src, dst) = if large {
            ("large", "partial")
        } else {
            ("source", "uploaded")
        };
        let bytes = std::fs::read(src)?;
        assert_eq!(bytes.len(), if large { 8388608 } else { 1301 });
        self.request(obtain(src, dst)).await?;
        let mut offset = 0;
        let mut opened = false;
        let mut closed = false;
        loop {
            let p = self.c.recv_mms_pdu().await?;
            let MmsPdu::ConfirmedRequest(b) = p else {
                let result = self.result(p, large.then_some(6))?;
                assert!(opened && offset > 0);
                if large {
                    assert!(offset < bytes.len());
                    println!("interrupted_bytes={offset}");
                } else {
                    assert!(closed);
                    assert_eq!(offset, bytes.len());
                    assert_eq!(result, tlv(0x9f2e, &[]));
                }
                break;
            };
            let mut s = &b[..];
            let invoke = tlv(2, take(&mut s, 2));
            let reply = if !opened {
                assert_eq!(s, open(src));
                opened = true;
                let size = if large {
                    vec![0, 128, 0, 0]
                } else {
                    vec![5, 21]
                };
                tlv(
                    0xbf48,
                    &[tlv(0x80, &[1]), tlv(0xa1, &tlv(0x80, &size))].concat(),
                )
            } else if s == tlv(0x9f49, &[1]) {
                assert!(!closed && offset < bytes.len());
                let end = (offset + 512).min(bytes.len());
                let data = tlv(0x80, &bytes[offset..end]);
                offset = end;
                tlv(
                    0xbf49,
                    &[data, tlv(0x81, &[if end < bytes.len() { 255 } else { 0 }])].concat(),
                )
            } else {
                assert!(!closed);
                assert_eq!(s, tlv(0x9f4a, &[1]));
                closed = true;
                tlv(0x9f4a, &[])
            };
            self.c
                .send_mms_pdu(&MmsPdu::ConfirmedResponse([invoke, reply].concat().into()))
                .await?;
        }
        Ok(())
    }
    async fn handle(&mut self) -> Result<Vec<u8>> {
        let b = self.call(open("uploaded"), None).await?;
        let mut body = take(&mut &b[..], 0xbf48);
        Ok(take(&mut body, 0x80).to_vec())
    }
    async fn verify(&mut self) -> Result<()> {
        let handle = self.handle().await?;
        let mut file = vec![];
        loop {
            let b = self.call(tlv(0x9f49, &handle), None).await?;
            let mut body = take(&mut &b[..], 0xbf49);
            let chunk = take(&mut body, 0x80);
            assert!(!chunk.is_empty() && file.len() + chunk.len() <= 1301);
            file.extend_from_slice(chunk);
            if !body.is_empty() && take(&mut body, 0x81) == [0] {
                break;
            }
        }
        assert_eq!(file, std::fs::read("source")?);
        assert_eq!(
            self.call(tlv(0x9f4a, &handle), None).await?,
            tlv(0x9f4a, &[])
        );
        Ok(())
    }
}
pub async fn run(port: u16) -> Result<()> {
    let mut writer = Peer::connect(port, "client").await?;
    let mut reader = Peer::connect(port, "observer").await?;
    reader.call(obtain("source", "blocked"), Some(6)).await?;
    reader.call(open("blocked"), Some(7)).await?;
    writer.upload(false).await?;
    reader.verify().await?;
    let held = writer.handle().await?;
    writer.upload(true).await?;
    reader.call(open("partial"), Some(7)).await?;
    writer.call(tlv(0x9f49, &held), Some(6)).await?;
    writer.call(path(0xbf4c, "uploaded"), Some(6)).await?;
    reader.verify().await?;
    let err = Peer::connect(port, "client")
        .await
        .err()
        .expect("revoked peer accepted");
    assert!(matches!(
        err.downcast_ref::<ClientError>(),
        Some(ClientError::TlsHandshake { .. })
    ));
    writer.c.close_raw();
    reader.c.close_raw();
    println!("TLS OK direct-shared-files");
    Ok(())
}
