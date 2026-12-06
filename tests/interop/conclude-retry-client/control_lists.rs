// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{D, Duration, OPER, V, VariableAccessSpec, decode_information_report};
use iec61850_mms::mms::{
    client::MmsConnection,
    pdu::{
        AccessResult::Success, DataAccessError, MmsPdu, ObjectName, ReadRequest, WriteOutcome,
        WriteRequest, decode_confirmed_read_response, decode_confirmed_write_response,
        encode_confirmed_read_request, encode_confirmed_write_request,
    },
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn exchange(c: &mut MmsConnection, id: u32, bytes: &[u8]) -> Result<Vec<u8>> {
    c.send_mms_pdu(&MmsPdu::decode(bytes)?).await?;
    let mut response = Default::default();
    c.recv_confirmed_response(id).await?.encode(&mut response);
    Ok(response.to_vec())
}
pub async fn run(port: u16, p: &str, oper: V) -> Result<()> {
    let mut c = MmsConnection::new();
    c.connect("127.0.0.1", port).await?;
    let select = p == "named-read";
    let denied = p.ends_with("-denied");
    let name = if select {
        ObjectName::AaSpecific("select".into())
    } else if p.starts_with("named-domain") {
        ObjectName::DomainSpecific {
            domain_id: D.into(),
            item_id: "mix".into(),
        }
    } else if p.starts_with("named-vmd") {
        ObjectName::VmdSpecific("mix".into())
    } else {
        ObjectName::AaSpecific("mix".into())
    };
    let mut before = None;
    for id in 1..=3 {
        let mut wire = Default::default();
        if id == 2 {
            let req = if select {
                WriteRequest::single_domain(D, OPER, oper.clone())
            } else {
                WriteRequest::named_list(
                    name.clone(),
                    vec![V::Integer(9), oper.clone(), V::Boolean(true)],
                )
            };
            encode_confirmed_write_request(id, &req, &mut wire);
            let (got, r) = decode_confirmed_write_response(&exchange(&mut c, id, &wire).await?)?;
            assert_eq!(got, id);
            let error = WriteOutcome::Failure(DataAccessError::ObjectAccessDenied);
            if select {
                assert_eq!(r.outcomes, [WriteOutcome::Success]);
                break;
            }
            assert_eq!(
                r.outcomes,
                [
                    WriteOutcome::Success,
                    if denied {
                        error.clone()
                    } else {
                        WriteOutcome::Success
                    },
                    error
                ]
            );
        } else {
            encode_confirmed_read_request(
                id,
                &ReadRequest::named_list(name.clone(), true),
                &mut wire,
            );
            let (got, r) = decode_confirmed_read_response(&exchange(&mut c, id, &wire).await?)?;
            assert_eq!(got, id);
            let values = r.list_of_access_result;
            assert_eq!(values.len(), if select { 2 } else { 3 });
            assert_eq!(values[0], Success(V::Integer(if id == 1 { 1 } else { 9 })));
            if select {
                assert!(matches!(&values[1],Success(V::VisibleString(s)) if !s.is_empty()));
                continue;
            }
            assert_eq!(values[2], Success(V::Boolean(false)));
            if id == 1 {
                before = Some(values[1].clone());
            } else if denied {
                assert_eq!(Some(&values[1]), before.as_ref());
            } else {
                assert_eq!(values[1], Success(oper.clone()));
            }
        }
    }
    if !select && !denied {
        let raw = if let Some(raw) = c.pop_pending_unconfirmed() {
            raw
        } else {
            let Some(MmsPdu::Unconfirmed(raw)) = c
                .recv_mms_pdu_with_timeout(Some(Duration::from_secs(2)))
                .await?
            else {
                panic!("missing termination")
            };
            raw
        };
        let report = decode_information_report(&raw)?;
        let VariableAccessSpec::ListOfVariable(names) = report.variable_access_spec else {
            panic!("unexpected termination")
        };
        assert_eq!(
            names,
            [ObjectName::DomainSpecific {
                domain_id: D.into(),
                item_id: OPER.into()
            }]
        );
        assert_eq!(report.list_of_access_result, [oper]);
    }
    assert!(c.pop_pending_unconfirmed().is_none());
    assert!(
        c.recv_mms_pdu_with_timeout(Some(Duration::from_millis(100)))
            .await?
            .is_none()
    );
    println!("INDEPENDENT CONTROL {p} PASS");
    Ok(())
}
