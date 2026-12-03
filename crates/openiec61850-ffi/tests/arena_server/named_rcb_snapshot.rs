//! Original copied RCB engineering is checked against versioned retained definitions.
use super::*;
use openiec61850_mms::variable_access::information_report::*;
pub(super) fn capture(e: &Endpoints, name: ObjectName<'_>) -> OpenIec61850ArenaNamedListIdentity {
    let (scope, domain, item) = match name {
        ObjectName::DomainSpecific { domain_id, item_id } => (2, domain_id, item_id),
        ObjectName::AssociationSpecific(item) => (3, &[][..], item),
        ObjectName::VmdSpecific(item) => (1, &[][..], item),
    };
    let name = OpenIec61850ArenaListName {
        scope,
        domain: if domain.is_empty() {
            ptr::null()
        } else {
            domain.as_ptr()
        },
        domain_length: domain.len(),
        item: item.as_ptr(),
        item_length: item.len(),
    };
    let mut identity = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(
                e.model,
                e.model_length,
                name,
                e.association,
                &raw mut identity,
            )
        }),
        0
    );
    identity
}
pub(super) fn define(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    name: ObjectName<'_>,
    invoke: u32,
) -> OpenIec61850ArenaNamedListIdentity {
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let mut bytes = [0; 512];
    let n = encode_define_named_variable_list_request_into(
        invoke,
        BorrowedNamedVariableList {
            name,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    decode_define_named_variable_list_response(&exchange(e, driver, peer, &bytes[..n], 4, false))
        .unwrap();
    capture(e, name)
}
fn retire(q: OpenIec61850ArenaReportOutboxRef, class: u32, sequence: u32) {
    for (index, value) in [false, true].into_iter().enumerate() {
        let (head, bytes) = outbox_api::head(q);
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(&bytes, InformationReportLimits::default()).unwrap(),
            if class == 1 {
                ReportClass::Unbuffered
            } else {
                ReportClass::Buffered
            },
            2,
        )
        .unwrap();
        assert_eq!(report.report_id, "report");
        assert_eq!(report.data_set, Some("LD/set"));
        assert_eq!(report.configuration_revision, Some(7));
        assert_eq!(report.sequence, Some(u16::try_from(sequence).unwrap()));
        let member = report.members().next().unwrap();
        assert_eq!(
            member.reference,
            Some(if index == 0 { "LD/a" } else { "LD/b" })
        );
        assert_eq!(
            member.value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(value))
        );
        outbox_api::retire(q, head.token);
    }
}
#[test]
fn named_rcb_snapshots_verify_current_datset_and_derive_segment_members_with_original_metadata() {
    for class in [1, 2] {
        let (mut connection, sl) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut model_bytes, ml) = model_api::model();
        let model = model_bytes.as_mut_ptr().cast();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 616) }),
            0
        );
        let mut config = rcb_config();
        config.class_ = class;
        config.options = [0x5c, 0xc0];
        config.sequence = if class == 1 { 255 } else { 65535 };
        let (mut rcb_bytes, rl) = rcb(config);
        let r = rcb_bytes.as_mut_ptr().cast();
        let commands = [
            OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 },
            OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 },
        ];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, rl, OWNER, 0, commands.as_ptr(), 2)
            }),
            0
        );
        let e = Endpoints {
            lcb_catalogs: None,
            lcb_catalog: None,
            lcb_group: None,
            lcb: None,
            association: OWNER.id,
            journal: None,
            group: None,
            log: None,
            server,
            server_length: sl,
            model,
            model_length: ml,
            rcb: r,
            rcb_length: rl,
            events: OpenIec61850ArenaEventStaging {
                arena: ptr::null_mut(),
                length: 0,
                bindings: ptr::null(),
                count: 0,
            },
        };
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        let name = ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"set",
        };
        let identity = define(&e, &mut driver, &mut peer, name, 250);
        let other = define(
            &e,
            &mut driver,
            &mut peer,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"other",
            },
            251,
        );
        decode_write_response_borrowed(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &write(252, false),
            2,
            false,
        ))
        .unwrap();
        let (mut scratch, wl) = snapshots_api::workspace();
        let members = snapshots_api::snapshot_members();
        let mut plans = snapshots_api::plans(&members);
        for plan in &mut plans {
            plan.members = model.cast();
        } // Named API must never read these.
        let mut queue = snapshots_api::queue(2);
        let q = queue.region();
        let mut input = OpenIec61850ArenaNamedSnapshotPublication {
            identity,
            publication: snapshots_api::publication(scratch.as_mut_ptr().cast(), wl, q, &plans),
        };
        let poll = |now, owner, input, out: &mut OpenIec61850ArenaServerRcbSample| {
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample_named_snapshot(
                    r, rl, owner, now, model, ml, input, out,
                )
            })
        };
        let mut out = OpenIec61850ArenaServerRcbSample {
            kind: 77,
            ..Default::default()
        };
        assert_eq!(
            poll(
                100,
                OpenIec61850ArenaServerRcbAssociation {
                    generation: 2,
                    ..OWNER
                },
                input,
                &mut out
            ),
            6
        );
        assert_eq!(
            poll(
                100,
                OWNER,
                OpenIec61850ArenaNamedSnapshotPublication {
                    identity: other,
                    ..input
                },
                &mut out
            ),
            6
        );
        let mut invalid = input;
        invalid.identity.generation += 1;
        assert_eq!(poll(100, OWNER, invalid, &mut out), 6);
        invalid = input;
        invalid.publication.count = 1;
        assert_eq!(poll(100, OWNER, invalid, &mut out), 1);
        assert_eq!(out.kind, 77);
        assert_eq!(info(r, rl).sequence, config.sequence);
        let calls = driver.backend.calls;
        assert_eq!(poll(5, OWNER, input, &mut out), 0);
        assert_eq!(driver.backend.calls, calls);
        assert_eq!((out.kind, out.reason, out.batch.reports), (1, 4, 2));
        let saved = out.batch.first;
        assert_eq!(poll(10, OWNER, input, &mut out), 4);
        assert_eq!(out.batch.first, saved);
        assert_eq!(info(r, rl).sequence, 0);
        retire(q, class, config.sequence);
        let mut bytes = [0; 256];
        let n = encode_delete_named_variable_list_request_into(
            253,
            BorrowedDeleteNamedVariableListRequest {
                scope: DeleteScope::Specific,
                names: BorrowedObjectNames::from_slice(&[name]),
                domain: None,
            },
            VariableAccessLimits::default(),
            &mut bytes,
        )
        .unwrap();
        decode_delete_named_variable_list_response(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &bytes[..n],
            8,
            false,
        ))
        .unwrap();
        out.kind = 77;
        assert_eq!(poll(100, OWNER, input, &mut out), 6);
        let replacement = define(&e, &mut driver, &mut peer, name, 254);
        assert_eq!(
            (replacement.slot, replacement.generation),
            (identity.slot, identity.generation + 1)
        );
        assert_eq!(poll(100, OWNER, input, &mut out), 6);
        assert_eq!(out.kind, 77);
        input.identity = replacement;
        assert_eq!(poll(10, OWNER, input, &mut out), 0);
        assert_eq!((out.kind, out.reason, out.batch.first.serial), (1, 8, 3));
        retire(q, class, 0);
        assert_eq!(info(r, rl).sequence, 1);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(r, rl) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_deinit(input.publication.arena, wl)
            }),
            0
        );
        outbox_api::deinit_queue(q);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
            0
        );
    }
}
