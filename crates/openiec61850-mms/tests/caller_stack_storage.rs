//! Caller-region layout bounds and complete original-layer separation.
use openiec61850_mms::runner::{CallerMmsBufferError as E, CallerMmsBufferLayout};

#[test]
fn every_short_region_and_invalid_layout_preserve_original_bytes() {
    let layout = CallerMmsBufferLayout {
        frame_bytes: 4,
        pdu_bytes: 8,
        metadata_bytes: 2,
    };
    let required = layout.required_bytes().unwrap();
    assert_eq!(required, 92);
    for short in 0..required {
        let mut region = [0xa5; 93];
        assert!(matches!(
            layout.partition(&mut region[..short]),
            Err(E::Capacity)
        ));
        assert_eq!(region, [0xa5; 93]);
    }
    for invalid in [
        CallerMmsBufferLayout {
            frame_bytes: 0,
            ..layout
        },
        CallerMmsBufferLayout {
            pdu_bytes: 0,
            ..layout
        },
        CallerMmsBufferLayout {
            metadata_bytes: 0,
            ..layout
        },
        CallerMmsBufferLayout {
            frame_bytes: usize::MAX,
            ..layout
        },
        CallerMmsBufferLayout {
            pdu_bytes: usize::MAX / 10 + 1,
            ..layout
        },
        CallerMmsBufferLayout {
            metadata_bytes: usize::MAX / 2 + 1,
            ..layout
        },
        CallerMmsBufferLayout {
            pdu_bytes: usize::MAX / 10,
            ..layout
        },
    ] {
        let mut region = [0xa5; 93];
        assert_eq!(invalid.required_bytes(), Err(E::Layout));
        assert!(matches!(invalid.partition(&mut region), Err(E::Layout)));
        assert_eq!(region, [0xa5; 93]);
    }
}

#[test]
fn original_regions_are_disjoint_and_reusable_without_initialization() {
    let layout = CallerMmsBufferLayout {
        frame_bytes: 4,
        pdu_bytes: 8,
        metadata_bytes: 2,
    };
    let mut region = [0xa5; 93];
    {
        let buffers = layout.partition(&mut region).unwrap();
        let presentation = buffers.acse.presentation;
        let session = presentation.session;
        for (index, bytes) in [
            session.cotp.receive_frame,
            session.cotp.transmit_frame,
            session.cotp.receive_tsdu,
            session.receive_ssdu,
            session.connection,
            session.transmit_session,
            presentation.proposed_contexts,
            presentation.receive_presentation,
            presentation.transmit_presentation,
            buffers.acse.application_context,
            buffers.acse.receive_acse,
            buffers.acse.transmit_acse,
            buffers.receive_mms,
            buffers.transmit_mms,
        ]
        .into_iter()
        .enumerate()
        {
            assert!(bytes.iter().all(|v| *v == 0xa5));
            bytes.fill(u8::try_from(index).unwrap());
        }
    }
    assert_eq!(region[92], 0xa5);
    let retained = region;
    {
        let _buffers = layout.partition(&mut region).unwrap();
    }
    assert_eq!(region, retained);
    assert_eq!(&region[..4], &[0; 4]);
    assert_eq!(&region[4..8], &[1; 4]);
    assert_eq!(&region[84..92], &[13; 8]);
}
