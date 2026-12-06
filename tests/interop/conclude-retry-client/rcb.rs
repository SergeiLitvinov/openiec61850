// SPDX-License-Identifier: MIT OR Apache-2.0
use V::{Boolean as B, Integer as I, Unsigned as U};
use iec61850_mms::mms::{
    client::BlockingMmsClient,
    pdu::{
        ErrorClass, MmsData as V, VariableAccessSpecification as Spec, decode_confirmed_error_pdu,
    },
};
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
    async fn write(&mut self, spec: Spec, values: Vec<V>, outcome: Outcome) -> Result<()> {
        self.id += 1;
        let mut expected = vec![WriteOutcome::Success; values.len()];
        let mut req = WriteRequest::named_list(domain("commands"), values);
        req.variable_access_spec = spec;
        let mut wire = Default::default();
        encode_confirmed_write_request(self.id, &req, &mut wire);
        let reply = self.exchange(&wire).await?;
        match outcome {
            Outcome::Denied => {
                let (id, e) = decode_confirmed_error_pdu(&reply)?;
                assert_eq!(id, self.id);
                assert_eq!(e.error_class, ErrorClass::Access(3));
                return Ok(());
            }
            Outcome::Partial => {
                *expected.last_mut().unwrap() =
                    WriteOutcome::Failure(iec61850_mms::DataAccessError::InvalidAddress)
            }
            Outcome::All => (),
        }
        let (id, r) = decode_confirmed_write_response(&reply)?;
        assert_eq!(id, self.id);
        assert_eq!(r.outcomes, expected);
        Ok(())
    }
    async fn read(&mut self, spec: Spec) -> Result<Vec<V>> {
        self.id += 1;
        let mut req = ReadRequest::named_list(domain("status"), false);
        req.variable_access_spec = spec;
        let mut wire = Default::default();
        encode_confirmed_read_request(self.id, &req, &mut wire);
        let (id, r) = decode_confirmed_read_response(&self.exchange(&wire).await?)?;
        assert_eq!(id, self.id);
        Ok(r.list_of_access_result
            .into_iter()
            .map(|v| match v {
                AccessResult::Success(x) => x,
                _ => panic!("{v:?}"),
            })
            .collect())
    }
}
enum Outcome {
    All,
    Denied,
    Partial,
}
use Outcome::*;
fn domain(item: &str) -> ObjectName {
    ObjectName::DomainSpecific {
        domain_id: "LD".into(),
        item_id: item.into(),
    }
}
fn direct(items: &[&str]) -> Spec {
    Spec::ListOfVariable(items.iter().map(|n| domain(n).into()).collect())
}
const R: &str = "LLN0$RP$r1$Resv";
const T: &str = "LLN0$RP$r1$BufTm";
const X: &str = "LLN0$RP$r1$RptEna";
const Y: &str = "LLN0$BR$r2$RptEna";
const BAD: &str = "LLN0$BR$r2$BufTm";
const P: &str = "LLN0$ST$input";
const L: &str = "LLN0$LG$log1$LogEna";
const F: &str = "LLN0$LG$log1$IntgPd";
fn scoped(p: &str, name: &str, items: &[&str]) -> Spec {
    Spec::VariableListName(match p {
        "named-aa" => ObjectName::AaSpecific(name.into()),
        "named-vmd" => ObjectName::VmdSpecific(name.into()),
        "named-domain" => domain(name),
        _ => return direct(items),
    })
}
async fn status(c: &mut Peer, p: &str, on: bool) -> Result<()> {
    let mut expected = [B(on), B(on), U(if on { 17 } else { 3 }), U(255), U(65535)];
    expected.rotate_left(match p {
        "named-domain" => 1,
        "named-vmd" => 2,
        _ => 0,
    });
    assert_eq!(
        c.read(scoped(
            p,
            "status",
            &[X, Y, T, "LLN0$RP$r1$SqNum", "LLN0$BR$r2$SqNum"]
        ))
        .await?,
        expected
    );
    Ok(())
}
fn bits(width: u8, first: u8) -> V {
    V::BitString {
        padding: 8 - width % 8,
        data: if width > 8 {
            vec![first, 0]
        } else {
            vec![first]
        },
    }
}
async fn flags(c: &mut Peer) -> Result<()> {
    assert_eq!(
        c.read(direct(&[
            "LLN0$RP$r1$OptFlds",
            "LLN0$BR$r2$OptFlds",
            "LLN0$RP$r1$TrgOps",
            "LLN0$BR$r2$TrgOps"
        ]))
        .await?,
        [bits(10, 0x54), bits(10, 0x54), bits(6, 0x7c), bits(6, 0x7c)]
    );
    Ok(())
}
async fn run(port: u16, p: &str) -> Result<()> {
    let mut c = Peer {
        c: MmsConnection::new(),
        id: 0,
    };
    c.c.connect("127.0.0.1", port).await?;
    let yes = B(true);
    match p {
        "joint-producers" => {
            for turn in 0..2 {
                let (point, period) = if turn == 0 {
                    c.write(
                        direct(&[P, R, T, F, L, X, Y]),
                        vec![I(9), B(true), U(17), U(250), B(true), B(true), B(true)],
                        All,
                    )
                    .await?;
                    (9, 250)
                } else {
                    c.write(
                        direct(&[P, L, F, L, F]),
                        vec![I(10), B(false), U(500), B(true), U(1000)],
                        Partial,
                    )
                    .await?;
                    (10, 500)
                };
                let v = c.read(direct(&[P, X, Y, L, F, "LLN0$LG"])).await?;
                assert_eq!(v.len(), 6);
                assert_eq!(v[..5], [I(point), B(true), B(true), B(true), U(period)]);
                assert!(
                    matches!(&v[5],V::Structure(g) if matches!(g.as_slice(),[V::Structure(l)] if l.len()==9))
                );
            }
        }
        "mixed-data" | "mixed-partial" => {
            if p == "mixed-partial" {
                c.write(
                    direct(&[P, R, X, BAD]),
                    vec![I(9), B(true), B(true), U(23)],
                    Partial,
                )
                .await?;
                assert_eq!(c.read(direct(&[P, X, Y])).await?, [I(9), B(true), B(false)]);
            }
            c.write(
                direct(&[P, R, X, T, X, Y]),
                vec![I(10), B(true), B(false), U(17), B(true), B(true)],
                All,
            )
            .await?;
            assert_eq!(c.read(direct(&[P, X, Y])).await?, [I(10), B(true), B(true)]);
            status(&mut c, p, true).await?;
        }
        "cycle" | "attributes" | "rollback" | "named-aa" | "named-vmd" | "named-domain" => {
            if p == "cycle" {
                flags(&mut c).await?;
            }
            if p == "attributes" {
                for block in ["RP$r1", "BR$r2"] {
                    for (field, v) in [
                        ("SqNum", U(1)),
                        ("ConfRev", U(1)),
                        ("OptFlds", bits(9, 0)),
                        ("OptFlds", bits(10, 128)),
                        ("TrgOps", bits(5, 0)),
                        ("TrgOps", bits(6, 128)),
                    ] {
                        c.write(
                            direct(&[R, &format!("LLN0${block}${field}")]),
                            vec![B(true), v],
                            Denied,
                        )
                        .await?;
                        assert_eq!(c.read(direct(&[R])).await?, [B(false)]);
                    }
                }
                flags(&mut c).await?;
            }
            if p == "rollback" {
                c.write(direct(&[R, X, BAD]), vec![B(true), B(true), U(23)], Denied)
                    .await?;
                assert_eq!(c.read(direct(&[R])).await?, [B(false)]);
                status(&mut c, p, false).await?;
            }
            let mut v = vec![yes; 6];
            v[match p {
                "named-domain" => 2,
                "named-vmd" => 3,
                _ => 1,
            }] = U(17);
            c.write(
                scoped(
                    p,
                    "commands",
                    &[R, T, Y, X, "LLN0$RP$r1$GI", "LLN0$BR$r2$GI"],
                ),
                v,
                All,
            )
            .await?;
            status(&mut c, p, true).await?;
            if p == "cycle" {
                flags(&mut c).await?;
            }
        }
        _ => panic!("unknown profile"),
    }
    println!("INDEPENDENT CALLER-RCB {p} PASS");
    Ok(())
}
fn main() -> Result<()> {
    let (_, runtime) = BlockingMmsClient::new()?.into_parts();
    runtime.block_on(run(
        std::env::args().nth(1).unwrap().parse()?,
        &std::env::args().nth(2).unwrap(),
    ))
}
