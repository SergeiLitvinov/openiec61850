//! Read-only management command exchange and atomic refusal.
use openiec61850_ethernet::apdu::{
    ApduLimits,
    management::{Directory, Lookup, Reply, Request, Selectors, respond},
};

#[test]
#[allow(clippy::format_collect, reason = "Collect formatted text fragments")]
fn command_results_and_global_error_preserve_order() {
    let dir = Directory {
        control: "CB",
        data_set: "DS",
        revision: 7,
        first_offset: 1,
        members: &["X", "Y"],
    };
    let mut output = [0; 160];
    let mut observations = Vec::new();
    use openiec61850_ethernet::{
        MacAddress, VlanId, VlanPriority, VlanTag, apdu::management::ManagementLink,
    };
    let client = MacAddress::new([2, 0, 0, 0, 0, 1]);
    let server = MacAddress::new([2, 0, 0, 0, 0, 2]);
    let mut frames = Vec::new();
    for (case, (input, owner, expected)) in [
        (&b"\x60\x16\x80\x01\x0c\xa1\x11\xa1\x0f\x80\x02\x43\x42\xa1\x09\x02\x01\x02\x02\x01\x05\x02\x01\x01"[..], Some(dir), &b"\x60\x1f\x80\x01\x0c\xa2\x1a\xa1\x18\x80\x02\x43\x42\x81\x01\x07\xa2\x0f\x80\x02\x44\x53\xa1\x09\x81\x01\x59\x82\x01\x01\x81\x01\x58"[..]),
        (&b"\x60\x16\x80\x01\x0c\xa1\x11\xa2\x0f\x80\x02\x43\x42\xa1\x09\x1a\x01\x59\x1a\x01\x5a\x1a\x01\x58"[..], Some(dir), &b"\x60\x1f\x80\x01\x0c\xa2\x1a\xa2\x18\x80\x02\x43\x42\x81\x01\x07\xa2\x0f\x80\x02\x44\x53\xa1\x09\x80\x01\x02\x82\x01\x01\x80\x01\x01"[..]),
        (&b"\x60\x16\x80\x01\x0c\xa1\x11\xa1\x0f\x80\x02\x43\x42\xa1\x09\x02\x01\x02\x02\x01\x05\x02\x01\x01"[..], None, &b"\x60\x0e\x80\x01\x0c\xa2\x09\xa1\x07\x80\x02\x43\x42\x83\x01\x01"[..]),
    ].into_iter().enumerate(){
        let request=Request{state_id:12,control:"CB",selectors:if case==1 {
            Selectors::References(&["Y","Z","X"])
        } else { Selectors::Offsets(&[2,5,1]) }};
        let mut encoded=[0;160];
        let size=request.encode(Default::default(),&mut encoded).unwrap();
        assert_eq!(&encoded[..size],input);
        let outgoing = ManagementLink { source:client, destination:server, app_id:1,
            vlan:(case == 1).then_some(VlanTag { priority:VlanPriority::new(4).unwrap(), drop_eligible:false, vlan_id:VlanId::new(17).unwrap() }) };
        let incoming = ManagementLink { source:server, destination:client, ..outgoing };
        let mut frame = [0;256];
        let len = outgoing.encode(&encoded[..size], Default::default(), &mut frame).unwrap().max(60);
        frames.push(frame[..len].to_vec());
        assert!(incoming.receive(&frame[..len], Default::default()).is_none());
        let query = outgoing.receive(&frame[..len], Default::default()).unwrap();
        let n=respond(query,owner,Default::default(),&mut output).unwrap();
        assert_eq!(&output[..n],expected);
        frame.fill(0);
        let len = incoming.encode(&output[..n], Default::default(), &mut frame).unwrap().max(60);
        frames.push(frame[..len].to_vec());
        match request.reply(incoming.receive(&frame[..len],Default::default()).unwrap(),Default::default()).unwrap() {
            Reply::Negative{reason:1,revision:None}=>assert_eq!(case,2),
            Reply::Positive{data_set:Some("DS"),revision:Some(7),mut results}=>{
                assert_eq!(results.len(),3);
                let want=if case==0 {[Lookup::Reference("Y"),Lookup::Error(1),Lookup::Reference("X")]}
                    else {[Lookup::Offset(2),Lookup::Error(1),Lookup::Offset(1)]};
                assert!(results.by_ref().eq(want));
                assert_eq!(results.len(),0);
            }
            _=>panic!("unexpected reply"),
        }
        observations.extend([encoded[..size].to_vec(), output[..n].to_vec()]);
        output.fill(0xcc);
        assert!(respond(input,owner,Default::default(),&mut output[..n-1]).is_err());
        assert_eq!(output,[0xcc;160]);
        assert!(respond(input,owner,ApduLimits{max_entries:2,..Default::default()},&mut output).is_err());
        assert_eq!(output,[0xcc;160]);
        let mut invalid=input.to_vec();
        let last=invalid.len()-2;
        invalid[last]=10;
        assert!(respond(&invalid,owner,Default::default(),&mut output).is_err());
        assert_eq!(output,[0xcc;160]);
    }
    for (variable, observations) in [
        ("OPENIEC_GSE_DIRECTORY_TRACE", observations),
        ("OPENIEC_GSE_FRAME_TRACE", frames),
    ] {
        let Some(path) = std::env::var_os(variable) else {
            continue;
        };
        std::fs::write(
            path,
            observations
                .iter()
                .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
    }
}

#[test]
fn management_link_checks_route_padding_and_capacity() {
    use openiec61850_ethernet::{EthernetLimits, MacAddress, apdu::management::ManagementLink};
    let link = ManagementLink {
        source: MacAddress::new([2; 6]),
        destination: MacAddress::new([4; 6]),
        vlan: None,
        app_id: 1,
    };
    let mut bytes = [0xaa; 64];
    assert!(
        link.encode(&[1, 2], Default::default(), &mut bytes[..23])
            .is_none()
    );
    assert!(
        link.encode(
            &[1, 2],
            EthernetLimits {
                max_payload_octets: 9,
                ..Default::default()
            },
            &mut bytes
        )
        .is_none()
    );
    assert_eq!(bytes, [0xaa; 64]);
    let len = link
        .encode(&[1, 2], Default::default(), &mut bytes)
        .unwrap();
    for pos in [0, 6, 12, 15, 17, 18, 21] {
        let mut changed = bytes;
        changed[pos] ^= 1;
        assert!(link.receive(&changed[..len], Default::default()).is_none());
    }
    assert!(link.receive(&bytes[..=len], Default::default()).is_none());
    bytes[len] = 0;
    assert_eq!(
        link.receive(&bytes[..=len], Default::default()),
        Some(&[1, 2][..])
    );
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
fn directory_round_trip_uses_the_returned_member_reference() {
    let members = ["LD0/GGIO1.AnIn12.mag.f", "LD0/GGIO1.Ind1.stVal"];
    let directory = Directory {
        control: "LD0/LLN0$GO$events",
        data_set: "LD0/LLN0$events",
        revision: 19,
        first_offset: 127,
        members: &members,
    };
    let limits = ApduLimits::default();
    let mut query = [0; 256];
    let mut forward = [0; 256];
    let mut reverse = [0; 256];
    for (index, expected) in members.into_iter().enumerate() {
        let offset = directory.first_offset + index as u32;
        let request = Request {
            state_id: 2 * offset,
            control: directory.control,
            selectors: Selectors::Offsets(&[offset]),
        };
        let size = request.encode(limits, &mut query).unwrap();
        let size = respond(&query[..size], Some(directory), limits, &mut forward).unwrap();
        let Reply::Positive {
            mut results,
            revision,
            data_set,
        } = request.reply(&forward[..size], limits).unwrap()
        else {
            panic!("offset lookup refused")
        };
        assert_eq!((revision, data_set), (Some(19), Some(directory.data_set)));
        let Some(Lookup::Reference(reference)) = results.next() else {
            panic!("missing reference")
        };
        assert_eq!(reference, expected);
        let inverse = Request {
            state_id: request.state_id + 1,
            selectors: Selectors::References(&[reference]),
            ..request
        };
        let size = inverse.encode(limits, &mut query).unwrap();
        let size = respond(&query[..size], Some(directory), limits, &mut reverse).unwrap();
        let Reply::Positive {
            results,
            revision,
            data_set,
        } = inverse.reply(&reverse[..size], limits).unwrap()
        else {
            panic!("reference lookup refused")
        };
        assert_eq!((revision, data_set), (Some(19), Some(directory.data_set)));
        assert!(results.eq([Lookup::Offset(offset)]));
    }
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
fn directory_negative_cases_keep_global_and_member_refusals_distinct() {
    let dir = Directory {
        control: "CB",
        data_set: "DS",
        revision: 7,
        first_offset: 1,
        members: &["X", "Y"],
    };
    let cases: [(&str, Selectors<'_>, &[Lookup<'_>]); 6] = [
        ("unknown", Selectors::Offsets(&[1]), &[]),
        (
            "CB",
            Selectors::Offsets(&[0, 1, 2]),
            &[
                Lookup::Error(1),
                Lookup::Reference("X"),
                Lookup::Reference("Y"),
            ],
        ),
        (
            "CB",
            Selectors::Offsets(&[1, 2, 3]),
            &[
                Lookup::Reference("X"),
                Lookup::Reference("Y"),
                Lookup::Error(1),
            ],
        ),
        (
            "CB",
            Selectors::References(&["Y", "X", "Z"]),
            &[Lookup::Offset(2), Lookup::Offset(1), Lookup::Error(1)],
        ),
        ("CB", Selectors::References(&["Z"]), &[Lookup::Error(1)]),
        ("unknown", Selectors::References(&["X"]), &[]),
    ];
    let mut trace = String::new();
    for (index, (control, selectors, expected)) in cases.into_iter().enumerate() {
        let request = Request {
            state_id: 20 + index as u32,
            control,
            selectors,
        };
        let mut query = [0; 128];
        let mut answer = [0; 128];
        let limits = ApduLimits::default();
        let len = request.encode(limits, &mut query).unwrap();
        let query = &query[..len];
        let len = respond(query, Some(dir), limits, &mut answer).unwrap();
        let answer = &answer[..len];
        match request.reply(answer, limits).unwrap() {
            Reply::Negative {
                reason: 1,
                revision: None,
            } => assert_eq!(control, "unknown"),
            Reply::Positive {
                revision: Some(7),
                data_set: Some("DS"),
                results,
            } => {
                assert_eq!(control, "CB");
                assert!(results.eq(expected.iter().copied()));
            }
            _ => panic!("unexpected directory response in case {index}"),
        }
        use std::fmt::Write;
        for bytes in [query, answer] {
            for byte in bytes {
                write!(trace, "{byte:02x}").unwrap();
            }
            trace.push('\n');
        }
    }
    if let Some(path) = std::env::var_os("OPENIEC_GSE_NEGATIVE_TRACE") {
        std::fs::write(path, trace).unwrap();
    }
}

#[test]
fn rejects_stale_and_incomplete_replies_before_iteration() {
    let offsets = [u32::MAX - 1, u32::MAX];
    let request = Request {
        state_id: u32::MAX,
        control: "CB",
        selectors: Selectors::Offsets(&offsets),
    };
    let long = "A".repeat(135);
    let members = [long.as_str(), "Z"];
    let directory = Directory {
        control: "CB",
        data_set: "DS",
        revision: u32::MAX,
        first_offset: offsets[0],
        members: &members,
    };
    let mut input = [0; 256];
    let mut output = [0; 256];
    let n = request.encode(Default::default(), &mut input).unwrap();
    let m = respond(
        &input[..n],
        Some(directory),
        Default::default(),
        &mut output,
    )
    .unwrap();
    let reply = &output[..m];
    let Reply::Positive { results, .. } = request.reply(reply, Default::default()).unwrap() else {
        panic!("expected data")
    };
    assert!(results.eq([Lookup::Reference(&long), Lookup::Reference("Z")]));
    for stale in [
        Request {
            state_id: 1,
            ..request
        },
        Request {
            control: "other",
            ..request
        },
        Request {
            selectors: Selectors::References(&["X", "Y"]),
            ..request
        },
        Request {
            selectors: Selectors::Offsets(&[1]),
            ..request
        },
        Request {
            selectors: Selectors::Offsets(&[1, 2, 3]),
            ..request
        },
    ] {
        assert!(stale.reply(reply, Default::default()).is_err());
    }
    output[m - 3] = 0x80; // Last result has the wrong type for the requested service.
    assert!(request.reply(&output[..m], Default::default()).is_err());
    let unsupported = b"\x60\x07\x80\x01\x0c\xa2\x02\x80\x00";
    assert!(request.reply(unsupported, Default::default()).is_err());
    let matching = Request {
        state_id: 12,
        ..request
    };
    assert!(matches!(
        matching.reply(unsupported, Default::default()),
        Ok(Reply::Unsupported)
    ));
    let minimal =
        b"\x60\x15\x80\x01\x0c\xa2\x10\xa1\x0e\x80\x02CB\xa2\x08\xa1\x06\x81\x01X\x81\x01Y";
    let Reply::Positive {
        revision: None,
        data_set: None,
        results,
    } = matching.reply(minimal, Default::default()).unwrap()
    else {
        panic!("expected data without optional fields")
    };
    assert!(results.eq([Lookup::Reference("X"), Lookup::Reference("Y")]));
    let invalid = Request {
        selectors: Selectors::References(&["X", ""]),
        ..matching
    };
    output.fill(0xcc);
    assert!(invalid.encode(Default::default(), &mut output).is_err());
    assert_eq!(output, [0xcc; 256]);
}
