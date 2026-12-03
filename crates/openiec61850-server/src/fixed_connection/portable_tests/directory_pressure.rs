//! Fragmented two-client directory continuation against one model and a blocked transmit FIFO.
use super::*;
use crate::{
    files::{FileBytes, FilePath, FileService, FileServiceLimits, FileStore, MemoryFileStore},
    report_control::AssociationId,
};
use alloc::boxed::Box;
use openiec61850_mms::{
    client::ServiceResult,
    file_service::{FileLimits, FileName, decode_file_directory_response},
};

const REPORT: &[u8] = b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01";
const NAMES: [&str; 3] = [
    "a-long-name-000000000000000000000000.bin",
    "b-long-name-000000000000000000000000.bin",
    "c-long-name-000000000000000000000000.bin",
];

fn next_service(
    model: &mut FixedMmsModel,
    connection: &mut MmsConnection<Pipe>,
    owner: AssociationId,
    client: &mut MmsClient<Pipe>,
    expected_id: u32,
) -> (ServiceResult, usize) {
    let mut reports = 0;
    for _ in 0..30000 {
        model
            .pump_connection_association(connection, context(), 1, owner)
            .unwrap();
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            MmsClientEvent::InformationReport(_) => reports += 1,
            MmsClientEvent::Service { invoke_id, result } => {
                assert_eq!(invoke_id, expected_id);
                return (result, reports);
            }
            other => panic!("unexpected directory client event: {other:?}"),
        }
    }
    panic!("directory service did not complete");
}

fn assert_page(result: ServiceResult, expected: &str, more: bool) {
    let ServiceResult::FileDirectory {
        entries,
        more_follows,
    } = result
    else {
        panic!("directory response expected");
    };
    assert_eq!(more_follows, more);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].components, [expected.as_bytes()]);
    assert_eq!(entries[0].size, 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One wire exchange links pressure, mutation and both client cursors"
)]
fn retained_directory_survives_other_clients_listing_and_mutation() {
    let (mut small, small_server, _) = pair_with_server_config(
        Some(80),
        MmsStackConfig {
            framing: openiec61850_osi::TpktStreamLimits {
                maximum_packet_len: 512,
                maximum_pending_transmit: 512,
            },
            ..MmsStackConfig::default()
        },
    );
    let (mut large, large_server, _) = pair_with_peer(Some(256));
    let (mut small_server, mut model) = small_server.into_parts();
    let (mut large_server, _) = large_server.into_parts();
    let (small_owner, large_owner) = (AssociationId(1), AssociationId(2));
    let mut store = MemoryFileStore::new(NAMES.len(), 16).unwrap();
    for name in NAMES {
        store
            .commit(
                &FilePath::new(name).unwrap(),
                FileBytes::from(&b"x"[..]),
                false,
            )
            .unwrap();
    }
    model
        .set_file_service(FileService::new(Box::new(store), FileServiceLimits::default()).unwrap());
    let blocked = small_server.stream().block_transmit.clone();
    let reads = small_server.stream().receive_calls.clone();
    small
        .enable_information_reports(
            openiec61850_mms::variable_access::information_report::InformationReportLimits::default(
            ),
        )
        .unwrap();
    blocked.set(true);
    let mut queued_reports = 0;
    while small_server
        .runner_mut()
        .queue_data::<Infallible>(REPORT)
        .is_ok()
    {
        queued_reports += 1;
    }
    assert!(queued_reports > 0);

    let limits = FileLimits::default();
    let first = small.file_directory(None, None, limits, 70).unwrap();
    let saved = (0..1000)
        .find_map(|_| {
            small.poll(context(), 1).unwrap();
            model
                .pump_connection_association(&mut small_server, context(), 1, small_owner)
                .unwrap();
            small_server
                .runner_mut()
                .prepared_server_output()
                .map(<[u8]>::to_vec)
        })
        .expect("the original directory reply is retained");
    assert!(saved.len() <= 80);
    let (id, original) = decode_file_directory_response(&saved, limits).unwrap();
    assert_eq!(id, first);
    assert!(original.more_follows);
    assert_eq!(original.entries.len(), 1);
    assert_eq!(original.entries[0].name.components, [NAMES[0].as_bytes()]);
    let receive_count = reads.get();

    let prefix = FileName {
        components: vec![b"b"],
    };
    let second = large
        .file_directory(Some(&prefix), None, limits, 70)
        .unwrap();
    assert_eq!(first, second);
    let (page, reports) = next_service(
        &mut model,
        &mut large_server,
        large_owner,
        &mut large,
        second,
    );
    assert_eq!(reports, 0);
    assert_page(page, NAMES[1], false);
    let old = FileName {
        components: vec![NAMES[0].as_bytes()],
    };
    let delete = large.file_delete(&old, limits, 70).unwrap();
    assert!(matches!(
        next_service(
            &mut model,
            &mut large_server,
            large_owner,
            &mut large,
            delete
        )
        .0,
        ServiceResult::FileDeleted
    ));
    assert_eq!(
        model
            .pump_connection_association(&mut small_server, context(), 1, small_owner)
            .unwrap(),
        MmsPumpStatus::WouldBlock
    );
    let expired = OperationContext::new(0, &Clock, &NeverCancel);
    assert!(
        model
            .pump_connection_association(&mut small_server, expired, 1, small_owner)
            .is_err()
    );
    assert_eq!(reads.get(), receive_count);
    assert_eq!(
        small_server.runner_mut().prepared_server_output(),
        Some(saved.as_slice())
    );

    blocked.set(false);
    let (page, reports) = next_service(
        &mut model,
        &mut small_server,
        small_owner,
        &mut small,
        first,
    );
    assert_eq!(reports, queued_reports);
    assert_page(page, NAMES[0], true);
    let mut after = old;
    for (name, more) in [(NAMES[1], true), (NAMES[2], false)] {
        let id = small
            .file_directory(None, Some(&after), limits, 70)
            .unwrap();
        let (page, reports) =
            next_service(&mut model, &mut small_server, small_owner, &mut small, id);
        assert_eq!(reports, 0);
        assert_page(page, name, more);
        after = FileName {
            components: vec![name.as_bytes()],
        };
    }
}
