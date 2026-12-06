// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::{
    ClientError,
    mms::{client::BlockingMmsClient, pdu::ErrorClass},
};

fn bits(bytes: &[u8], unused: usize) -> Option<Vec<bool>> {
    Some(
        (0..bytes.len() * 8 - unused)
            .map(|i| bytes[i / 8] & (128 >> (i % 8)) != 0)
            .collect(),
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let (l, p) = (args[2].parse::<i64>()?, args[3].parse::<i64>()?);
    let mode = args[4].as_str();
    let mut client = BlockingMmsClient::new()?;
    client.connect("127.0.0.1", args[1].parse()?)?;
    let id = client.association_id();
    assert_ne!(id, 0);
    for i in 0..if mode == "lifecycle" { 7 } else { 2 } {
        let result = client.status(i % 2 == 1);
        let expected = match (mode, i) {
            ("deny" | "deny-handler" | "invalid-permit", _) | ("lifecycle", 4) => {
                Err(ErrorClass::Access(3))
            }
            ("reject" | "bad-enum" | "bad-padding" | "oversize" | "alias", _)
            | ("lifecycle", 1) => Err(ErrorClass::Service(0)),
            ("lifecycle", 0 | 2) => Ok((2, 1, bits(&[0xa0], 4))),
            ("lifecycle", 3 | 5) => Ok((1, 3, bits(&[0xc3, 0xa0], 5))),
            ("lifecycle", 6) => Ok((3, 2, None)),
            ("callback-max-detail", _) => Ok((2, 3, bits(&[0xa0; 256], 4))),
            ("dynamic" | "callback", 1) => Ok((2, 3, None)),
            ("max-detail", _) => {
                let mut data = [0; 256];
                data[0] = 0xa0;
                Ok((l, p, bits(&data, 4)))
            }
            ("states", _) if (l + p) % 2 == 1 => Ok((l, p, bits(&[0xa0], 4))),
            ("states" | "keep" | "callback" | "dynamic", _) => Ok((l, p, None)),
            _ => {
                let (n, u) = mode.strip_prefix("wire-").unwrap().split_once('-').unwrap();
                let unused = u.parse::<usize>()?;
                let mut data: Vec<_> = (1..n.parse::<usize>()?).map(|b| b as u8).collect();
                data.push(255 << unused);
                Ok((l, p, bits(&data, unused)))
            }
        };
        if matches!(&expected, Ok((_, _, Some(detail))) if detail.len() > 128) {
            assert!(
                matches!(result, Err(ClientError::PduParse(ref reason)) if reason == "malformed mms pdu"),
                "{mode}: {result:?}"
            );
            assert_eq!(client.association_id(), id);
            continue;
        }
        let actual = match result {
            Ok(s) => Ok((
                s.logical_status.code(),
                s.physical_status.code(),
                s.local_detail,
            )),
            Err(ClientError::ServiceError { error_class, .. }) => Err(error_class),
            Err(e) => return Err(e.into()),
        };
        assert_eq!(actual, expected, "{mode} request {i}");
        assert_eq!(client.association_id(), id);
    }
    let identity = client.identify()?;
    assert!(
        !identity.vendor_name.is_empty()
            && !identity.model_name.is_empty()
            && !identity.revision.is_empty()
    );
    assert_eq!(client.association_id(), id);
    println!("STATUS OK");
    Ok(())
}
