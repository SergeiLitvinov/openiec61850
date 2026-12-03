//! All-source/alias preflight and late-source refusal before original physical activation.
use super::*;
#[allow(
    clippy::too_many_arguments,
    reason = "Keep every independent original owner explicit"
)]
pub(super) fn probe(
    r: &mut Router,
    l: &mut Logs,
    logs: OpenIec61850ArenaIedLogs,
    settings: OpenIec61850ArenaIedSettings,
    reports: OpenIec61850ArenaIedReports,
    publication: OpenIec61850ArenaIedSettingLogs,
    identity: OpenIec61850ArenaNamedListIdentity,
    mismatched_log_members: bool,
) {
    let request = write(
        &[name(b"A", b"LLN0$SP$SGCB$ActSG")],
        &[BorrowedData::Unsigned(2)],
    );
    for mode in 0..7 + usize::from(mismatched_log_members) {
        let mut identities = [identity; 2];
        match mode {
            1 => identities[1].generation += 1,
            2 => identities[1].namespace += 1,
            _ => {}
        }
        let mut input = OpenIec61850ArenaIedNamedSettingLogs {
            publication,
            data_sets: identities.as_ptr(),
            count: 2,
        };
        let mut streams: [OpenIec61850ArenaEventStream; 4] =
            unsafe { core::slice::from_raw_parts(publication.reports.streams, 4) }
                .try_into()
                .unwrap();
        let mut binding = unsafe { *streams[1].events.bindings };
        match mode {
            0 => input.count = 1,
            3 => input.data_sets = r.runtime.model.as_ptr().cast(),
            4 => input.data_sets = publication.reports.workspace.cast(),
            5 => {
                binding.member.source = 1;
                streams[1].events.bindings = &raw const binding;
                input.publication.reports.streams = streams.as_ptr();
            }
            6 => {
                streams[1].events.count = 0;
                streams[1].events.bindings = core::ptr::null();
                input.publication.reports.streams = streams.as_ptr();
            }
            _ => {}
        }
        let mut output = [0xa5; 4096];
        let mut used = 999;
        let handle = if mode >= 6 {
            openiec61850_arena_server_ied_handle_qualified_settings_logs
        } else {
            openiec61850_arena_server_ied_handle_named_settings_logs
        };
        let status = no_alloc(|| unsafe {
            handle(
                r.runtime.model.as_mut_ptr().cast(),
                r.runtime.model_length,
                r.controls.as_mut_ptr().cast(),
                r.control_length,
                r.work.as_mut_ptr().cast(),
                r.work_length,
                reports,
                settings,
                logs,
                input,
                policy(),
                1,
                span(&request),
                output.as_mut_ptr(),
                output.len(),
                &raw mut used,
            )
        });
        if [0, 3, 4].contains(&mode) {
            assert_ne!(status, 0, "descriptor/alias mode={mode}");
            assert_eq!(used, 999);
            assert_eq!(output, [0xa5; 4096]);
        } else {
            assert_eq!(status, 0, "member refusal mode={mode}");
            let results = decode_write_response_borrowed(&output[..used]).unwrap();
            assert!(matches!(
                results.1.iter().next(),
                Some(WriteResult::Failure(_))
            ));
        }
        assert_eq!([r.callbacks[0].calls, r.callbacks[1].calls], [0, 0]);
        for report in &mut r.reports {
            assert_eq!(report::pending(report), 0);
        }
        for journal in &mut l.journals {
            assert_eq!(
                journal_api::usage(journal.0.as_mut_ptr().cast(), journal.1),
                0
            );
        }
        let endpoints = r.entries();
        let out = r.call(
            &endpoints,
            127,
            &read(&[name(b"A", b"LLN0$SG$Setting$setVal")]),
            4096,
            1,
        );
        assert_eq!(out.0, 0);
        assert_eq!(
            decode_read_response_borrowed(&out.2[..out.1])
                .unwrap()
                .1
                .iter()
                .next(),
            Some(BorrowedAccessResult::Success(BorrowedData::Integer(11)))
        );
    }
}
