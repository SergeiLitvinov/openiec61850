// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{ACTIVE, CONFIRM, EDIT, SE, SG, V};
use iec61850_mms::mms::{
    client::MmsConnection,
    pdu::{
        AccessResult, MmsPdu, ObjectName, ReadRequest, WriteOutcome, WriteRequest,
        decode_confirmed_read_response, decode_confirmed_write_response,
        encode_confirmed_read_request, encode_confirmed_write_request,
    },
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
struct Peer {
    c: MmsConnection,
    id: u32,
}
impl Peer {
    async fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        self.c.send_mms_pdu(&MmsPdu::decode(bytes)?).await?;
        let response = self.c.recv_confirmed_response(self.id).await?;
        let mut wire = Default::default();
        response.encode(&mut wire);
        Ok(wire.to_vec())
    }
    async fn write(&mut self, req: WriteRequest, refuse: bool) -> Result<()> {
        self.id += 1;
        let mut wire = Default::default();
        encode_confirmed_write_request(self.id, &req, &mut wire);
        let (id, r) = decode_confirmed_write_response(&self.exchange(&wire).await?)?;
        assert_eq!(id, self.id);
        let mut expected = vec![WriteOutcome::Success; req.list_of_data.len()];
        if refuse {
            *expected.last_mut().unwrap() =
                WriteOutcome::Failure(iec61850_mms::DataAccessError::ObjectAccessUnsupported);
        }
        assert_eq!(r.outcomes, expected);
        Ok(())
    }
    async fn read(&mut self, req: ReadRequest, expected: Vec<V>) -> Result<()> {
        self.id += 1;
        let mut wire = Default::default();
        encode_confirmed_read_request(self.id, &req, &mut wire);
        let (id, r) = decode_confirmed_read_response(&self.exchange(&wire).await?)?;
        assert_eq!(id, self.id);
        assert_eq!(
            r.list_of_access_result,
            expected
                .into_iter()
                .map(AccessResult::Success)
                .collect::<Vec<_>>()
        );
        Ok(())
    }
}
fn scoped(profile: &str, name: &str) -> ObjectName {
    match profile {
        "group-aa" => ObjectName::AaSpecific(name.into()),
        "group-domain" => ObjectName::DomainSpecific {
            domain_id: "A".into(),
            item_id: name.into(),
        },
        "group-vmd" => ObjectName::VmdSpecific(name.into()),
        _ => unreachable!(),
    }
}
fn ordered(profile: &str, mut values: Vec<V>) -> Vec<V> {
    match profile {
        "group-domain" => values.swap(0, 1),
        "group-vmd" => values[..3].rotate_left(1),
        "group-aa" => (),
        _ => unreachable!(),
    }
    values
}
pub async fn run(port: u16, profile: &str) -> Result<()> {
    use V::{Boolean as B, Integer as I, Unsigned as U};
    let mut peer = Peer {
        c: MmsConnection::new(),
        id: 0,
    };
    peer.c.connect("127.0.0.1", port).await?;
    let input = "LLN0$ST$input";
    let commands = [
        ("A", input, B(true)),
        ("A", EDIT, U(2)),
        ("B", EDIT, U(3)),
        ("A", SE, I(33)),
        ("B", SE, I(44)),
        ("B", "LLN0$SE$S$flag", B(true)),
        ("A", CONFIRM, B(true)),
        ("B", CONFIRM, B(true)),
        ("A", ACTIVE, U(2)),
        ("B", ACTIVE, U(3)),
    ];
    let refuse = std::env::args().nth(3).as_deref() == Some("--refuse");
    if profile == "group-steps" {
        for (d, k, v) in commands {
            peer.write(
                WriteRequest::single_domain(d, k, v),
                refuse && d == "B" && k == ACTIVE,
            )
            .await?;
        }
    } else {
        let values = ordered(profile, commands.into_iter().map(|(_, _, v)| v).collect());
        peer.write(
            WriteRequest::named_list(scoped(profile, "group"), values),
            refuse,
        )
        .await?;
    }
    if refuse {
        for scope in ["group-aa", "group-domain", "group-vmd"] {
            peer.read(
                ReadRequest::named_list(scoped(scope, "state"), true),
                ordered(scope, vec![I(33), I(100), B(false), B(true), U(2), U(1)]),
            )
            .await?;
        }
        peer.read(ReadRequest::single_domain("B", EDIT), vec![U(0)])
            .await?;
        peer.write(WriteRequest::single_domain("B", ACTIVE, U(3)), false)
            .await?;
    }
    for (d, group, value, flag) in [("A", 2, 33, input), ("B", 3, 44, "LLN0$SG$S$flag")] {
        for (key, v) in [
            (SG, I(value)),
            (ACTIVE, U(group)),
            (EDIT, U(0)),
            (flag, B(true)),
        ] {
            peer.read(ReadRequest::single_domain(d, key), vec![v])
                .await?;
        }
    }
    // All three lists have the same name but different member orders.
    for scope in ["group-aa", "group-domain", "group-vmd"] {
        peer.read(
            ReadRequest::named_list(scoped(scope, "state"), true),
            ordered(scope, vec![I(33), I(44), B(true), B(true), U(2), U(3)]),
        )
        .await?;
    }
    println!("INDEPENDENT-SGCB {profile} PASS");
    Ok(())
}
