use super::*;
use crate::*;
use openiec61850_mms::data::{Data, encode_data};
use std::{ffi::c_void, ptr};
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn config() -> OpenIec61850StaticProcessConfig {
    OpenIec61850StaticProcessConfig {
        max_variables: 16,
        max_identifier_octets: 256,
        max_input_octets: 1024 * 1024,
    }
}
fn row(value: &[u8]) -> OpenIec61850StaticProcessVariable {
    OpenIec61850StaticProcessVariable {
        domain: b"IEDLD".as_ptr(),
        domain_len: 5,
        item: b"LLN0$CF$Cfg$enabled".as_ptr(),
        item_len: 19,
        encoded_value: value.as_ptr(),
        encoded_value_len: value.len(),
        encoded_type: ptr::null(),
        encoded_type_len: 0,
        encoded_triggers: ptr::null(),
        encoded_triggers_len: 0,
        remote_writable: 0,
    }
}
fn input(rows: &[OpenIec61850StaticProcessVariable]) -> OpenIec61850StaticProcessInput {
    OpenIec61850StaticProcessInput {
        vendor: span(b"v"),
        model: span(b"m"),
        revision: span(b"r"),
        variables: rows.as_ptr(),
        variable_count: rows.len(),
    }
}
fn definition(name: &[u8]) -> Vec<u8> {
    use openiec61850_mms::variable_access::{
        NamedVariableListWithAccess, ObjectName, VariableSpecification,
        encode_define_named_variable_list_request_with_access,
    };
    let mut wire = Vec::new();
    encode_define_named_variable_list_request_with_access(
        0,
        &NamedVariableListWithAccess {
            name: ObjectName::DomainSpecific {
                domain_id: b"IEDLD",
                item_id: name,
            },
            variables: vec![VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"IEDLD",
                    item_id: b"LLN0$CF$Cfg$enabled",
                },
                alternate_access: None,
            }],
        },
        &mut wire,
    )
    .unwrap();
    wire
}
#[test]
fn static_data_set_abi_is_atomic_bounded_and_rejects_aliases() {
    let value = [0x83, 1, 0xff];
    let rows = [row(&value)];
    let mut model = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_model_create_static(input(&rows), config(), &raw mut model) },
        OPENIEC61850_STATUS_OK
    );
    let wire = definition(b"LLN0$events");
    *unsafe { &mut *model }.model.data_sets_mut() =
        openiec61850_server::data_set::DataSetRegistry::new(
            openiec61850_server::data_set::DataSetLimits {
                max_static_data_sets: 1,
                ..openiec61850_server::data_set::DataSetLimits::default()
            },
        )
        .unwrap();
    let malformed = [0xff];
    let batch = [span(&wire), span(&malformed)];
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, batch.as_ptr(), 2, 1024) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert!(
        unsafe { &mut *model }
            .model
            .data_sets_mut()
            .visible(openiec61850_server::report_control::AssociationId(0))
            .next()
            .is_none()
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, batch.as_ptr(), 1, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, ptr::null(), 1, 1024) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_data_sets(
                model,
                batch.as_ptr().cast::<u8>().wrapping_add(1).cast(),
                1,
                1024,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, model.cast(), 1, 1024) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let aliased = [OpenIec61850Bytes {
        data: model.cast(),
        length: 1,
    }];
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, aliased.as_ptr(), 1, 1024) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, ptr::null(), 4097, 1024) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, batch.as_ptr(), 1, 1024) },
        OPENIEC61850_STATUS_OK
    );
    drop(wire);
    let another = definition(b"LLN0$another");
    let another_rows = [span(&another)];
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, another_rows.as_ptr(), 1, 1024) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { &mut *model }
            .model
            .data_sets_mut()
            .visible(openiec61850_server::report_control::AssociationId(1))
            .count(),
        1
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_data_sets(model, ptr::null(), 0, 1024) },
        OPENIEC61850_STATUS_OK
    );
    unsafe { openiec61850_model_destroy(model) };
}
#[test]
fn owned_static_model_works_after_input_buffers_are_dropped() {
    let mut value = Vec::new();
    encode_data(&Data::Boolean(true), &mut value).unwrap();
    let mut model = ptr::null_mut();
    let rows = [row(&value)];
    // SAFETY: initialized row/input and disjoint writable output.
    assert_eq!(
        unsafe { openiec61850_model_create_static(input(&rows), config(), &raw mut model) },
        OPENIEC61850_STATUS_OK
    );
    value.fill(0);
    drop(value);
    assert_eq!(
        unsafe { openiec61850_model_read(model, span(b"IEDLD/LLN0.Cfg.enabled"), span(b"CF")) },
        OPENIEC61850_STATUS_OK
    );
    let mut required = 0;
    assert_eq!(
        unsafe { openiec61850_model_result(model, ptr::null_mut(), 0, &raw mut required) },
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    let mut copy = vec![0; required];
    assert_eq!(
        unsafe {
            openiec61850_model_result(model, copy.as_mut_ptr(), copy.len(), &raw mut required)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        openiec61850_mms::data::decode_data(&copy).unwrap(),
        Data::Boolean(true)
    );
    unsafe { openiec61850_model_destroy(model) };
}
#[test]
fn invalid_extents_flags_quotas_and_aliases_preserve_out() {
    let value = [0x83, 1, 0xff];
    let base = row(&value);
    let mut out = ptr::null_mut();
    for bad in [
        OpenIec61850StaticProcessVariable {
            remote_writable: 2,
            ..base
        },
        OpenIec61850StaticProcessVariable {
            encoded_value: ptr::null(),
            ..base
        },
        OpenIec61850StaticProcessVariable {
            encoded_type_len: usize::MAX,
            ..base
        },
    ] {
        assert_eq!(
            unsafe { openiec61850_model_create_static(input(&[bad]), config(), &raw mut out) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert!(out.is_null());
    }
    let tiny = OpenIec61850StaticProcessConfig {
        max_input_octets: 1,
        ..config()
    };
    assert_eq!(
        unsafe { openiec61850_model_create_static(input(&[base]), tiny, &raw mut out) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert!(out.is_null());
    let malformed = OpenIec61850StaticProcessVariable {
        encoded_value: [0xff].as_ptr(),
        encoded_value_len: 1,
        ..base
    };
    assert_eq!(
        unsafe { openiec61850_model_create_static(input(&[malformed]), config(), &raw mut out) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert!(out.is_null());
    let mut descriptor = [base];
    let overlapping = descriptor.as_mut_ptr().cast::<*mut OpenIec61850Model>();
    assert_eq!(
        unsafe { openiec61850_model_create_static(input(&descriptor), config(), overlapping) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    for field in 0..5 {
        let mut bad = base;
        let pointer = (&raw mut out).cast::<u8>();
        match field {
            0 => {
                bad.domain = pointer;
                bad.domain_len = 1;
            }
            1 => {
                bad.item = pointer;
                bad.item_len = 1;
            }
            2 => {
                bad.encoded_value = pointer;
                bad.encoded_value_len = 1;
            }
            3 => {
                bad.encoded_type = pointer;
                bad.encoded_type_len = 1;
            }
            _ => {
                bad.encoded_triggers = pointer;
                bad.encoded_triggers_len = 1;
            }
        }
        assert_eq!(
            unsafe { openiec61850_model_create_static(input(&[bad]), config(), &raw mut out) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert!(out.is_null());
    }
    let identity_rows = [base];
    let identities = OpenIec61850StaticProcessInput {
        vendor: OpenIec61850Bytes {
            data: (&raw mut out).cast(),
            length: 1,
        },
        ..input(&identity_rows)
    };
    assert_eq!(
        unsafe { openiec61850_model_create_static(identities, config(), &raw mut out) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let unaligned = OpenIec61850StaticProcessInput {
        variables: (descriptor.as_ptr().cast::<u8>().wrapping_add(1)).cast(),
        ..input(&descriptor)
    };
    assert_eq!(
        unsafe { openiec61850_model_create_static(unaligned, config(), &raw mut out) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
}
#[derive(Default)]
struct Counts {
    accept: usize,
    destroy: usize,
}
unsafe extern "C" fn accept(context: *mut c_void, _: *mut OpenIec61850Transport) -> i32 {
    unsafe { &mut *context.cast::<Counts>() }.accept += 1;
    0
}
unsafe extern "C" fn destroy(context: *mut c_void) {
    unsafe { &mut *context.cast::<Counts>() }.destroy += 1;
}
unsafe extern "C" fn now(_: *mut c_void) -> u64 {
    1
}
unsafe extern "C" fn admit(_: *mut c_void, _: *const u8, _: usize) -> u8 {
    1
}
unsafe extern "C" fn authorize(_: *mut c_void, _: u64, _: u32, _: *const u8, _: usize) -> u8 {
    1
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one listener ownership scenario covers all pre-poll loaders and post-poll rejection"
)]
fn static_server_transfers_listener_only_after_validation_and_polls_explicitly() {
    let value = [0x85, 1, 10];
    let base = OpenIec61850StaticProcessVariable {
        encoded_type: [0x85, 1, 16].as_ptr(),
        encoded_type_len: 3,
        ..row(&value)
    };
    let mut out = ptr::null_mut();
    let mut counts = Counts::default();
    let listener = OpenIec61850Listener {
        context: (&raw mut counts).cast(),
        accept: Some(accept),
        destroy: Some(destroy),
    };
    let clock = OpenIec61850Clock {
        context: ptr::null_mut(),
        now_ms: Some(now),
    };
    let callbacks = OpenIec61850ServerCallbacks {
        context: ptr::null_mut(),
        accept: Some(admit),
        authorize: Some(authorize),
    };
    let invalid = OpenIec61850StaticProcessVariable {
        remote_writable: 2,
        ..base
    };
    assert_eq!(
        unsafe {
            openiec61850_ied_server_create_static_transport(
                input(&[invalid]),
                config(),
                listener,
                clock,
                1,
                callbacks,
                &raw mut out,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert!(out.is_null());
    assert_eq!((counts.accept, counts.destroy), (0, 0));
    assert_eq!(
        unsafe {
            openiec61850_ied_server_create_static_transport(
                input(&[base]),
                config(),
                listener,
                clock,
                1,
                callbacks,
                &raw mut out,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!((counts.accept, counts.destroy), (0, 0));
    let mut event = 0;
    let tracking = OpenIec61850StaticServiceTracking {
        max_records: 128,
        max_object_reference_octets: 256,
        max_query_records: 64,
    };
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_branch_access_policy(out, 2) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_branch_access_policy(out, 0) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe {
            openiec61850_ied_server_apply_static_service_tracking(out, &raw const tracking, 1, 4096)
        },
        OPENIEC61850_STATUS_OK
    );
    let file_config = OpenIec61850StaticFileService {
        handles: 4,
        handles_per_association: 2,
        snapshot_bytes: 1024,
        file_bytes: 512,
        chunk_bytes: 128,
        directory_entries: 4,
    };
    let mut file_builder = Box::new(OpenIec61850MemoryFiles {
        store: Some(openiec61850_server::files::MemoryFileStore::new(4, 1024).unwrap()),
    });
    assert_eq!(
        unsafe {
            openiec61850_ied_server_apply_static_file_service(
                out,
                file_config,
                &raw mut *file_builder,
                4096,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert!(file_builder.store.is_none());
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_log_controls(out, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
    let journal = journals::tests::row();
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_journals(out, &raw const journal, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!((counts.accept, counts.destroy), (0, 0));
    let substitution = OpenIec61850StaticSubstitution {
        domain: span(b"IEDLD"),
        item: span(b"LLN0$CF$Cfg$enabled"),
        encoded_value: span(&[0x85, 1, 20]),
    };
    assert_eq!(
        unsafe {
            openiec61850_ied_server_apply_static_substitutions(
                out,
                &raw const substitution,
                1,
                4096,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!((counts.accept, counts.destroy), (0, 0));
    let deadband = OpenIec61850StaticDeadband {
        domain: span(b"IEDLD"),
        item: span(b"LLN0$CF$Cfg$enabled"),
        threshold: 0.25,
    };
    assert_eq!(
        unsafe {
            openiec61850_ied_server_apply_static_deadbands(out, &raw const deadband, 1, 4096)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!((counts.accept, counts.destroy), (0, 0));
    let wire = definition(b"LLN0$events");
    let definitions = [span(&wire)];
    assert_eq!(
        unsafe {
            openiec61850_ied_server_apply_static_data_sets(out, definitions.as_ptr(), 1, 1024)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!((counts.accept, counts.destroy), (0, 0));
    assert_eq!(
        unsafe {
            openiec61850_ied_server_apply_static_reports(out, [report_row()].as_ptr(), 1, 4096)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_branch_access_policy(out, 1) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_set_name_list_scan_entries(out, 8) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_set_name_list_scan_entries(out, 0) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_poll(out, &raw mut event) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(counts.accept, 1);
    assert_eq!(
        unsafe { openiec61850_ied_server_set_name_list_scan_entries(out, 9) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_branch_access_policy(out, 1) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_service_tracking(out, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe {
            openiec61850_ied_server_apply_static_file_service(
                out,
                file_config,
                &raw mut *file_builder,
                4096,
            )
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_log_controls(out, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_journals(out, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_substitutions(out, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_deadbands(out, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe {
            openiec61850_ied_server_apply_static_controls(out, ptr::null(), 0, ptr::null(), 4096)
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_reports(out, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_apply_static_data_sets(out, ptr::null(), 0, 1024) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    unsafe { openiec61850_ied_server_destroy(out) };
    assert_eq!(counts.destroy, 1);
}

fn report_row() -> OpenIec61850StaticReportControl {
    OpenIec61850StaticReportControl {
        domain: span(b"IEDLD"),
        item: span(b"LLN0$RP$events"),
        report_id: span(b"report"),
        data_set: span(b"IEDLD/LLN0$events"),
        report_class: 0,
        configuration_revision: 7,
        buffer_time: 0,
        integrity_period: 0,
        has_integrity_period: 0,
        triggers: 0xf8,
        options: [0x58, 0x80],
        limits: OpenIec61850ReportLimits {
            max_members: 4096,
            max_reference_length: 1024,
            max_value_size: 1024 * 1024,
            max_pending_events: 16384,
            max_pending_bytes: 16 * 1024 * 1024,
            max_report_entries: 1024,
            max_checkpoint_size: 64 * 1024 * 1024,
        },
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one owned handle validates all nested boundaries, rollback and lifetime before destruction"
)]
fn report_abi_validates_all_fields_and_rolls_back_before_publication() {
    use openiec61850_mms::variable_access::{AccessResult, ObjectName, VariableSpecification};
    let value = [0x83, 1, 0xff];
    let mut model = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_model_create_static(input(&[row(&value)]), config(), &raw mut model)
        },
        OPENIEC61850_STATUS_OK
    );
    let wire = definition(b"LLN0$events");
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_data_sets(model, [span(&wire)].as_ptr(), 1, 4096)
        },
        OPENIEC61850_STATUS_OK
    );
    let base = report_row();
    for bad in [
        OpenIec61850StaticReportControl {
            report_class: 2,
            ..base
        },
        OpenIec61850StaticReportControl {
            has_integrity_period: 2,
            ..base
        },
        OpenIec61850StaticReportControl {
            integrity_period: 1,
            ..base
        },
        OpenIec61850StaticReportControl {
            triggers: 1,
            ..base
        },
        OpenIec61850StaticReportControl {
            domain: OpenIec61850Bytes {
                data: ptr::null(),
                length: 1,
            },
            ..base
        },
        OpenIec61850StaticReportControl {
            data_set: OpenIec61850Bytes {
                data: base.data_set.data,
                length: usize::MAX,
            },
            ..base
        },
        OpenIec61850StaticReportControl {
            limits: OpenIec61850ReportLimits {
                max_members: 0,
                ..base.limits
            },
            ..base
        },
        OpenIec61850StaticReportControl {
            limits: OpenIec61850ReportLimits {
                max_pending_bytes: usize::MAX,
                ..base.limits
            },
            ..base
        },
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_reports(model, [bad].as_ptr(), 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    for field in 0..4 {
        let mut bad = base;
        let alias = OpenIec61850Bytes {
            data: model.cast(),
            length: 1,
        };
        match field {
            0 => {
                bad.domain = alias;
            }
            1 => {
                bad.item = alias;
            }
            2 => {
                bad.report_id = alias;
            }
            _ => {
                bad.data_set = alias;
            }
        }
        assert_eq!(
            unsafe { openiec61850_model_apply_static_reports(model, [bad].as_ptr(), 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        unsafe { openiec61850_model_apply_static_reports(model, model.cast(), 1, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let descriptors = [base];
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_reports(
                model,
                descriptors.as_ptr().cast::<u8>().wrapping_add(1).cast(),
                1,
                4096,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_reports(model, ptr::null(), 17, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_reports(model, descriptors.as_ptr(), 1, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    let malformed = OpenIec61850StaticReportControl {
        item: span(b"LLN0$RP$bad"),
        options: [0x80, 0],
        ..base
    };
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_reports(model, [base, malformed].as_ptr(), 2, 4096)
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    let mut identity = b"owned-report".to_vec();
    let owned = OpenIec61850StaticReportControl {
        report_id: span(&identity),
        ..base
    };
    assert_eq!(
        unsafe { openiec61850_model_apply_static_reports(model, [owned].as_ptr(), 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    identity.fill(0);
    drop(identity);
    assert_eq!(
        unsafe { &*model }.model.read_local(&VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"IEDLD",
                item_id: b"LLN0$RP$events$RptID"
            },
            alternate_access: None,
        }),
        AccessResult::Success(Data::VisibleString(b"owned-report"))
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_reports(model, descriptors.as_ptr(), 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_reports(model, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
    unsafe { openiec61850_model_destroy(model) };
}
