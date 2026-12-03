//! Original ABI mutation fixtures; queued for the combined verification pass.
use super::*;
use crate::OPENIEC61850_STATUS_OK;
use openiec61850_mms::{
    data::{Data, encode_data},
    variable_access::{
        AccessResult, VariableSpecification,
        type_description::{TypeDescription, TypeLimits, encode_type},
    },
};
use openiec61850_server::fixed_model::{FixedMmsModel, FixedModelLimits};
use std::ptr;
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn identity(item: &[u8]) -> OpenIec61850VariableName {
    OpenIec61850VariableName {
        domain: span(b"D"),
        item: span(item),
    }
}
fn model() -> Box<OpenIec61850Model> {
    let mut model =
        FixedMmsModel::new_variables(b"v", b"m", b"1", vec![], FixedModelLimits::default())
            .unwrap();
    for item in [b"LLN0$ST$A$stVal", b"LLN0$ST$B$stVal"] {
        model
            .add_variable(
                FixedVariable {
                    domain: b"D".to_vec(),
                    item: item.to_vec(),
                    encoded_value: vec![0x83, 1, 0],
                },
                TypeDescription::Boolean,
            )
            .unwrap();
    }
    Box::new(OpenIec61850Model {
        origin: None,
        model,
        result: vec![0xaa],
    })
}
fn read<'a>(model: &'a OpenIec61850Model, item: &[u8]) -> AccessResult<'a> {
    model.model.read_local(&VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"D",
            item_id: item,
        },
        alternate_access: None,
    })
}
fn kind(kind: &TypeDescription) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_type(kind, TypeLimits::default(), &mut bytes).unwrap();
    bytes
}
#[test]
fn replacement_preserves_policy_and_late_malformed_row_preserves_entire_batch() {
    let mut model = model();
    model
        .model
        .set_remote_writable(
            ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"LLN0$ST$A$stVal",
            },
            false,
        )
        .unwrap();
    let encoded_type = kind(&TypeDescription::Boolean);
    let row = OpenIec61850VariableReplacement {
        name: identity(b"LLN0$ST$A$stVal"),
        encoded_value: span(&[0x83, 1, 0xff]),
        encoded_type: span(&encoded_type),
    };
    let bad = OpenIec61850VariableReplacement {
        name: identity(b"LLN0$ST$B$stVal"),
        encoded_type: span(&[0xa2]),
        ..row
    };
    assert_eq!(
        unsafe {
            openiec61850_model_replace_variables(&raw mut *model, [row, bad].as_ptr(), 2, 4096)
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        read(&model, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
    assert_eq!(
        unsafe { openiec61850_model_replace_variables(&raw mut *model, &raw const row, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(true))
    );
    assert_eq!(model.result, [0xaa]);
}
#[test]
fn rename_swap_and_remove_use_the_same_owned_model_and_preserve_failed_batch() {
    let mut model = model();
    let a = identity(b"LLN0$ST$A$stVal");
    let b = identity(b"LLN0$ST$B$stVal");
    let rows = [
        OpenIec61850VariableRename {
            source: a,
            destination: b,
        },
        OpenIec61850VariableRename {
            source: b,
            destination: a,
        },
    ];
    assert_eq!(
        unsafe { openiec61850_model_rename_variables(&raw mut *model, rows.as_ptr(), 2, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe {
            openiec61850_model_remove_variables(
                &raw mut *model,
                [a, identity(b"missing")].as_ptr(),
                2,
                4096,
            )
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        read(&model, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
    assert_eq!(
        unsafe { openiec61850_model_remove_variables(&raw mut *model, &raw const a, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert!(matches!(
        read(&model, b"LLN0$ST$A$stVal"),
        AccessResult::Failure(_)
    ));
    assert_eq!(
        read(&model, b"LLN0$ST$B$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
}
#[test]
fn bounds_nulls_and_aliases_are_rejected_before_mutation() {
    let mut model = model();
    let row = identity(b"LLN0$ST$A$stVal");
    assert_eq!(
        unsafe { openiec61850_model_remove_variables(ptr::null_mut(), &raw const row, 1, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_remove_variables(&raw mut *model, ptr::null(), 1025, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_remove_variables(
                &raw mut *model,
                &raw const row,
                1,
                mem::size_of_val(&row) - 1,
            )
        },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    let handle = &raw mut *model;
    assert_eq!(
        unsafe { openiec61850_model_remove_variables(handle, handle.cast(), 1, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let alias = OpenIec61850VariableName {
        domain: OpenIec61850Bytes {
            data: handle.cast(),
            length: 1,
        },
        ..row
    };
    assert_eq!(
        unsafe { openiec61850_model_remove_variables(handle, &raw const alias, 1, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_remove_variables(handle, ptr::null(), 0, 1) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
}
#[test]
fn data_set_dependencies_prevent_abi_removal_rename_and_type_change() {
    let mut model = model();
    model
        .model
        .data_sets_mut()
        .define_dynamic(
            openiec61850_server::report_control::AssociationId(91),
            "$AA/kept".into(),
            vec!["D/LLN0$ST$A$stVal".into()],
        )
        .unwrap();
    let name = identity(b"LLN0$ST$A$stVal");
    assert_eq!(
        unsafe { openiec61850_model_remove_variables(&raw mut *model, &raw const name, 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    let rename = OpenIec61850VariableRename {
        source: name,
        destination: identity(b"LLN0$ST$C$stVal"),
    };
    assert_eq!(
        unsafe { openiec61850_model_rename_variables(&raw mut *model, &raw const rename, 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    let encoded_type = kind(&TypeDescription::Unsigned(32));
    let mut encoded_value = Vec::new();
    encode_data(&Data::Unsigned(7), &mut encoded_value).unwrap();
    let row = OpenIec61850VariableReplacement {
        name,
        encoded_value: span(&encoded_value),
        encoded_type: span(&encoded_type),
    };
    assert_eq!(
        unsafe { openiec61850_model_replace_variables(&raw mut *model, &raw const row, 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        read(&model, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
}

#[test]
fn rename_with_data_sets_retargets_all_scopes_and_preserves_result_bytes() {
    use openiec61850_server::report_control::AssociationId;
    let mut owned = model();
    owned
        .model
        .data_sets_mut()
        .define_static("D/LLN0$set".into(), vec!["D/LLN0$ST$A$stVal".into()])
        .unwrap();
    owned
        .model
        .data_sets_mut()
        .define_dynamic(
            AssociationId(7),
            "$AA/set".into(),
            vec!["D/LLN0$ST$A$stVal".into()],
        )
        .unwrap();
    let handle = &raw mut *owned;
    let rows = [OpenIec61850VariableRename {
        source: identity(b"LLN0$ST$A$stVal"),
        destination: identity(b"LLN0$ST$C$stVal"),
    }];
    assert_ne!(
        unsafe { openiec61850_model_rename_variables(handle, rows.as_ptr(), 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe {
            openiec61850_model_rename_variables_with_data_sets(handle, rows.as_ptr(), 1, 4096)
        },
        OPENIEC61850_STATUS_OK
    );
    for reference in ["D/LLN0$set", "$AA/set"] {
        assert_eq!(
            owned
                .model
                .data_sets_mut()
                .resolve(AssociationId(7), reference)
                .unwrap()
                .members,
            vec!["D/LLN0$ST$C$stVal"]
        );
    }
    assert_eq!(owned.result, vec![0xaa]);
    assert_eq!(
        read(&owned, b"LLN0$ST$C$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
    let alias = handle.cast::<OpenIec61850VariableRename>();
    assert_eq!(
        unsafe { openiec61850_model_rename_variables_with_data_sets(handle, alias, 1, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(owned.result, vec![0xaa]);
}

#[test]
fn removal_with_data_sets_preserves_batch_atomicity_and_empty_definition() {
    use openiec61850_server::report_control::AssociationId;
    let mut owned = model();
    owned
        .model
        .data_sets_mut()
        .define_static("D/LLN0$set".into(), vec!["D/LLN0$ST$A$stVal".into()])
        .unwrap();
    let handle = &raw mut *owned;
    let bad = [identity(b"LLN0$ST$A$stVal"), identity(b"LLN0$ST$missing")];
    assert_ne!(
        unsafe {
            openiec61850_model_remove_variables_with_data_sets(
                handle,
                bad.as_ptr(),
                bad.len(),
                4096,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&owned, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
    assert_eq!(
        owned
            .model
            .data_sets_mut()
            .resolve(AssociationId(1), "D/LLN0$set")
            .unwrap()
            .members
            .len(),
        1
    );
    assert_eq!(
        unsafe {
            openiec61850_model_remove_variables_with_data_sets(handle, bad.as_ptr(), 1, 4096)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        owned
            .model
            .data_sets_mut()
            .resolve(AssociationId(1), "D/LLN0$set")
            .unwrap()
            .members,
        Vec::<String>::new()
    );
    assert_eq!(
        read(&owned, b"LLN0$ST$B$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
    assert_eq!(owned.result, vec![0xaa]);
}

#[test]
fn report_control_removal_validates_flag_and_batch_preserving_result() {
    use openiec61850_server::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
    let mut owned = model();
    owned
        .model
        .data_sets_mut()
        .define_static("D/LLN0$set".into(), vec!["D/LLN0$ST$A$stVal".into()])
        .unwrap();
    owned
        .model
        .add_report_control(
            b"D",
            b"LLN0$RP$r",
            ReportConfig {
                report_id: "r".into(),
                data_set: "D/LLN0$set".into(),
                class: ReportClass::Unbuffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    let handle = &raw mut *owned;
    let names = [identity(b"LLN0$RP$r"), identity(b"LLN0$RP$missing")];
    assert_eq!(
        unsafe { openiec61850_model_remove_report_controls(handle, names.as_ptr(), 1, 2, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_ne!(
        unsafe { openiec61850_model_remove_report_controls(handle, names.as_ptr(), 2, 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe { openiec61850_model_remove_report_controls(handle, names.as_ptr(), 1, 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(owned.result, vec![0xaa]);
    assert_eq!(
        read(&owned, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
}

#[test]
fn log_control_removal_preserves_result_process_and_all_target_admission() {
    let mut owned = model();
    owned
        .model
        .data_sets_mut()
        .define_static("D/LLN0$set".into(), vec!["D/LLN0$ST$A$stVal".into()])
        .unwrap();
    owned
        .model
        .add_log_control(
            b"D",
            b"LLN0$LG$log",
            "D/LLN0$set",
            "D/LLN0$journal",
            0,
            0x40,
        )
        .unwrap();
    let handle = &raw mut *owned;
    let names = [identity(b"LLN0$LG$log"), identity(b"LLN0$LG$missing")];
    assert_ne!(
        unsafe { openiec61850_model_remove_log_controls(handle, names.as_ptr(), 2, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe { openiec61850_model_remove_log_controls(handle, names.as_ptr(), 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(owned.result, vec![0xaa]);
    assert_eq!(
        read(&owned, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
    owned
        .model
        .add_log_control(
            b"D",
            b"LLN0$LG$log",
            "D/LLN0$set",
            "D/LLN0$journal",
            0,
            0x40,
        )
        .unwrap();
}

#[test]
fn data_set_removal_scope_flags_and_missing_targets_preserve_definitions() {
    use openiec61850_server::report_control::AssociationId;
    let mut owned = model();
    let reference = "D/LLN0$set";
    owned
        .model
        .data_sets_mut()
        .define_static(reference.into(), vec!["D/LLN0$ST$A$stVal".into()])
        .unwrap();
    owned
        .model
        .data_sets_mut()
        .define_dynamic(AssociationId(7), reference.into(), vec![])
        .unwrap();
    let handle = &raw mut *owned;
    let row = OpenIec61850DataSetRemoval {
        reference: span(reference.as_bytes()),
        owner: 7,
        scope: 1,
        reserved: 0,
    };
    let invalid = OpenIec61850DataSetRemoval { reserved: 1, ..row };
    assert_eq!(
        unsafe { openiec61850_model_remove_data_sets(handle, &raw const invalid, 1, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let invalid = OpenIec61850DataSetRemoval { scope: 0, ..row };
    assert_eq!(
        unsafe { openiec61850_model_remove_data_sets(handle, &raw const invalid, 1, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let absent = OpenIec61850DataSetRemoval { owner: 8, ..row };
    assert_ne!(
        unsafe { openiec61850_model_remove_data_sets(handle, &raw const absent, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe { openiec61850_model_remove_data_sets(handle, &raw const row, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        owned
            .model
            .data_sets_mut()
            .resolve(AssociationId(7), reference)
            .unwrap()
            .scope,
        openiec61850_server::data_set::DataSetScope::Static
    );
    assert_eq!(owned.result, vec![0xaa]);
    let static_row = OpenIec61850DataSetRemoval {
        owner: 0,
        scope: 0,
        ..row
    };
    assert_eq!(
        unsafe { openiec61850_model_remove_data_sets(handle, &raw const static_row, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert!(
        owned
            .model
            .data_sets_mut()
            .resolve(AssociationId(7), reference)
            .is_none()
    );
    assert_eq!(
        read(&owned, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
}

#[test]
fn journal_removal_validates_discard_flag_and_preserves_history_and_result_on_rejection() {
    use openiec61850_mms::journal::JournalLimits;
    use openiec61850_server::logging::{LogLimits, LogStore};
    let mut owned = model();
    owned
        .model
        .add_journal(
            "D/LLN0$journal".into(),
            "D/LLN0$ST$A$stVal".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    owned
        .model
        .append_journal(
            "D/LLN0$journal",
            1_694_498_816_000,
            1,
            &Data::Boolean(false),
        )
        .unwrap();
    let handle = &raw mut *owned;
    let rows = [span(b"D/LLN0$journal"), span(b"D/LLN0$missing")];
    assert_eq!(
        unsafe { openiec61850_model_remove_journals(handle, rows.as_ptr(), 1, 2, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_remove_journals(handle, rows.as_ptr(), 1, 0, 4096) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_ne!(
        unsafe { openiec61850_model_remove_journals(handle, rows.as_ptr(), 2, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    owned
        .model
        .append_journal("D/LLN0$journal", 1_694_498_816_001, 1, &Data::Boolean(true))
        .unwrap();
    assert_eq!(
        unsafe { openiec61850_model_remove_journals(handle, rows.as_ptr(), 1, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert!(
        owned
            .model
            .append_journal("D/LLN0$journal", 1_694_498_816_002, 1, &Data::Boolean(true))
            .is_err()
    );
    assert_eq!(owned.result, vec![0xaa]);
    assert_eq!(
        read(&owned, b"LLN0$ST$A$stVal"),
        AccessResult::Success(Data::Boolean(false))
    );
}

#[test]
fn data_set_replacement_abi_preserves_result_and_rejects_invalid_scope_or_late_definition() {
    use openiec61850_mms::variable_access::{
        NamedVariableListWithAccess, encode_define_named_variable_list_request_with_access,
    };
    let mut model = model();
    model
        .model
        .data_sets_mut()
        .define_static("D/LLN0$set".into(), vec![])
        .unwrap();
    let mut encoded = Vec::new();
    encode_define_named_variable_list_request_with_access(
        1,
        &NamedVariableListWithAccess {
            name: ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"LLN0$set",
            },
            variables: vec![VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"D",
                    item_id: b"LLN0$ST$A$stVal",
                },
                alternate_access: None,
            }],
        },
        &mut encoded,
    )
    .unwrap();
    let row = OpenIec61850DataSetReplacement {
        encoded_definition: span(&encoded),
        owner: 0,
        scope: 0,
        reserved: 0,
    };
    let before = model
        .model
        .data_sets_mut()
        .resolve(
            openiec61850_server::report_control::AssociationId(0),
            "D/LLN0$set",
        )
        .cloned();
    let invalid = OpenIec61850DataSetReplacement {
        encoded_definition: span(&[0xff]),
        ..row
    };
    assert_ne!(
        unsafe {
            openiec61850_model_replace_data_sets(&raw mut *model, [row, invalid].as_ptr(), 2, 8192)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        model
            .model
            .data_sets_mut()
            .resolve(
                openiec61850_server::report_control::AssociationId(0),
                "D/LLN0$set"
            )
            .cloned(),
        before
    );
    let invalid = OpenIec61850DataSetReplacement { owner: 1, ..row };
    assert_eq!(
        unsafe {
            openiec61850_model_replace_data_sets(&raw mut *model, &raw const invalid, 1, 8192)
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_replace_data_sets(&raw mut *model, &raw const row, 1, 8192) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        model
            .model
            .data_sets_mut()
            .resolve(
                openiec61850_server::report_control::AssociationId(0),
                "D/LLN0$set"
            )
            .unwrap()
            .members
            .len(),
        1
    );
    assert_eq!(model.result, vec![0xaa]);
}

#[test]
fn data_set_observer_replacement_rejects_invalid_history_policy() {
    assert_eq!(
        unsafe {
            openiec61850_model_replace_data_sets_with_observers(
                core::ptr::null_mut(),
                core::ptr::null(),
                0,
                8192,
                3,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "The same live ABI model verifies rollback and successful retry"
)]
fn data_set_observer_replacement_rolls_back_when_log_is_enabled() {
    use openiec61850_mms::variable_access::{
        NamedVariableListWithAccess, encode_define_named_variable_list_request_with_access,
    };
    use openiec61850_server::report_control::AssociationId;
    use openiec61850_server::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
    let mut model = model();
    let reference = "D/LLN0$set";
    let old_member = "D/LLN0$ST$A$stVal";
    let new_member = "D/LLN0$ST$B$stVal";
    model
        .model
        .data_sets_mut()
        .define_static(reference.into(), vec![old_member.into()])
        .unwrap();
    model
        .model
        .add_report_control(
            b"D",
            b"LLN0$RP$r",
            ReportConfig {
                report_id: "report".into(),
                data_set: reference.into(),
                class: ReportClass::Unbuffered,
                configuration_revision: 7,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    let journal = "D/LLN0$journal";
    model
        .model
        .add_log_control(b"D", b"LLN0$LG$log", reference, journal, 100, 0x40)
        .unwrap();
    model
        .model
        .append_journal(journal, 1_694_498_816_002, 1, &Data::Boolean(true))
        .unwrap();
    let enable = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"D",
            item_id: b"LLN0$LG$log$LogEna",
        },
        alternate_access: None,
    };
    let mut encoded = Vec::new();
    encode_define_named_variable_list_request_with_access(
        1,
        &NamedVariableListWithAccess {
            name: ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"LLN0$set",
            },
            variables: vec![VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"D",
                    item_id: b"LLN0$ST$B$stVal",
                },
                alternate_access: None,
            }],
        },
        &mut encoded,
    )
    .unwrap();
    let row = OpenIec61850DataSetReplacement {
        encoded_definition: span(&encoded),
        owner: 0,
        scope: 0,
        reserved: 0,
    };
    for (enabled, member, revision) in [(true, old_member, 7), (false, new_member, 8)] {
        model
            .model
            .update_local(&enable, &Data::Boolean(enabled))
            .unwrap();
        let result = unsafe {
            openiec61850_model_replace_data_sets_with_observers(
                &raw mut *model,
                &raw const row,
                1,
                8192,
                2,
            )
        };
        assert_eq!(result == OPENIEC61850_STATUS_OK, !enabled);
        assert_eq!(
            model
                .model
                .data_sets_mut()
                .resolve(AssociationId(0), reference)
                .unwrap()
                .members,
            [member]
        );
        assert_eq!(
            read(&model, b"LLN0$RP$r$ConfRev"),
            AccessResult::Success(Data::Unsigned(revision))
        );
        assert_eq!(
            read(&model, b"LLN0$LG$log$LogRef"),
            AccessResult::Success(Data::VisibleString(journal.as_bytes()))
        );
        assert_eq!(model.result, [0xaa]);
    }
}

#[test]
fn log_rebind_abi_copies_inputs_and_preserves_result_on_success_and_late_failure() {
    let mut model = model();
    model
        .model
        .data_sets_mut()
        .define_static("D/LLN0$set".into(), vec!["D/LLN0$ST$A$stVal".into()])
        .unwrap();
    model
        .model
        .add_log_control(
            b"D",
            b"LLN0$LG$log",
            "D/LLN0$set",
            "D/LLN0$journal",
            100,
            0x40,
        )
        .unwrap();
    model
        .model
        .data_sets_mut()
        .define_static("D/LLN0$new".into(), vec!["D/LLN0$ST$B$stVal".into()])
        .unwrap();
    let row = OpenIec61850LogControlBinding {
        name: identity(b"LLN0$LG$log"),
        data_set: span(b"D/LLN0$new"),
        journal: span(b"D/LLN0$journal"),
    };
    let missing = OpenIec61850LogControlBinding {
        name: identity(b"LLN0$LG$missing"),
        ..row
    };
    assert_ne!(
        unsafe {
            openiec61850_model_rebind_log_controls(
                &raw mut *model,
                [row, missing].as_ptr(),
                2,
                8192,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$LG$log$DatSet"),
        AccessResult::Success(Data::VisibleString(b"D/LLN0$set"))
    );
    assert_eq!(
        unsafe { openiec61850_model_rebind_log_controls(&raw mut *model, &raw const row, 1, 8192) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$LG$log$DatSet"),
        AccessResult::Success(Data::VisibleString(b"D/LLN0$new"))
    );
    let detached = OpenIec61850LogControlBinding {
        data_set: span(b""),
        journal: span(b""),
        ..row
    };
    assert_eq!(
        unsafe {
            openiec61850_model_rebind_log_controls(&raw mut *model, &raw const detached, 1, 8192)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$LG$log$LogRef"),
        AccessResult::Success(Data::VisibleString(b""))
    );
    assert_eq!(
        read(&model, b"LLN0$LG$log$DatSet"),
        AccessResult::Success(Data::VisibleString(b""))
    );
    assert_eq!(
        unsafe { openiec61850_model_rebind_log_controls(&raw mut *model, &raw const row, 1, 8192) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$LG$log$LogRef"),
        AccessResult::Success(Data::VisibleString(b"D/LLN0$journal"))
    );
    assert_eq!(model.result, vec![0xaa]);
}

#[test]
fn report_rebind_abi_rejects_flag_and_late_target_then_preserves_result_on_success() {
    use openiec61850_server::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
    let mut model = model();
    for (reference, item) in [
        ("D/LLN0$old", "D/LLN0$ST$A$stVal"),
        ("D/LLN0$new", "D/LLN0$ST$B$stVal"),
    ] {
        model
            .model
            .data_sets_mut()
            .define_static(reference.into(), vec![item.into()])
            .unwrap();
    }
    model
        .model
        .add_report_control(
            b"D",
            b"LLN0$RP$r",
            ReportConfig {
                report_id: "report".into(),
                data_set: "D/LLN0$old".into(),
                class: ReportClass::Unbuffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    let row = OpenIec61850ReportControlBinding {
        name: identity(b"LLN0$RP$r"),
        data_set: span(b"D/LLN0$new"),
    };
    assert_eq!(
        unsafe {
            openiec61850_model_rebind_report_controls(&raw mut *model, &raw const row, 1, 3, 8192)
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let invalid = OpenIec61850ReportControlBinding {
        name: identity(b"LLN0$RP$missing"),
        ..row
    };
    assert_ne!(
        unsafe {
            openiec61850_model_rebind_report_controls(
                &raw mut *model,
                [row, invalid].as_ptr(),
                2,
                0,
                8192,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$RP$r$ConfRev"),
        AccessResult::Success(Data::Unsigned(1))
    );
    assert_eq!(
        unsafe {
            openiec61850_model_rebind_report_controls(&raw mut *model, &raw const row, 1, 0, 8192)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$RP$r$ConfRev"),
        AccessResult::Success(Data::Unsigned(2))
    );
    assert_eq!(
        read(&model, b"LLN0$RP$r$DatSet"),
        AccessResult::Success(Data::VisibleString(b"D/LLN0$new"))
    );
    assert_eq!(model.result, vec![0xaa]);
}

#[test]
fn journal_rename_abi_migrates_producer_metadata_and_preserves_result_on_late_failure() {
    let mut model = model();
    model
        .model
        .data_sets_mut()
        .define_static("D/LLN0$set".into(), vec!["D/LLN0$ST$A$stVal".into()])
        .unwrap();
    model
        .model
        .add_log_control(
            b"D",
            b"LLN0$LG$log",
            "D/LLN0$set",
            "D/LLN0$journal",
            100,
            0x40,
        )
        .unwrap();
    let row = OpenIec61850JournalRename {
        source: span(b"D/LLN0$journal"),
        destination: span(b"D/LLN0$new"),
    };
    let missing = OpenIec61850JournalRename {
        source: span(b"D/LLN0$missing"),
        destination: span(b"D/LLN0$other"),
    };
    assert_ne!(
        unsafe {
            openiec61850_model_rename_journals(&raw mut *model, [row, missing].as_ptr(), 2, 8192)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$LG$log$LogRef"),
        AccessResult::Success(Data::VisibleString(b"D/LLN0$journal"))
    );
    assert_eq!(
        unsafe { openiec61850_model_rename_journals(&raw mut *model, &raw const row, 1, 8192) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$LG$log$LogRef"),
        AccessResult::Success(Data::VisibleString(b"D/LLN0$new"))
    );
    assert_eq!(model.result, vec![0xaa]);
}

#[test]
fn service_rename_abi_moves_report_and_log_names_without_changing_bindings_or_result() {
    use openiec61850_server::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
    let mut model = model();
    model
        .model
        .data_sets_mut()
        .define_static("D/LLN0$set".into(), vec!["D/LLN0$ST$A$stVal".into()])
        .unwrap();
    model
        .model
        .add_log_control(
            b"D",
            b"LLN0$LG$log",
            "D/LLN0$set",
            "D/LLN0$journal",
            100,
            0x40,
        )
        .unwrap();
    model
        .model
        .add_report_control(
            b"D",
            b"LLN0$RP$r",
            ReportConfig {
                report_id: "persistent-id".into(),
                data_set: "D/LLN0$set".into(),
                class: ReportClass::Unbuffered,
                configuration_revision: 10,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    let log = OpenIec61850VariableRename {
        source: identity(b"LLN0$LG$log"),
        destination: identity(b"LLN0$LG$new"),
    };
    let missing = OpenIec61850VariableRename {
        source: identity(b"LLN0$LG$missing"),
        destination: identity(b"LLN0$LG$other"),
    };
    assert_ne!(
        unsafe {
            openiec61850_model_rename_log_controls(
                &raw mut *model,
                [log, missing].as_ptr(),
                2,
                8192,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$LG$log$DatSet"),
        AccessResult::Success(Data::VisibleString(b"D/LLN0$set"))
    );
    assert_eq!(
        unsafe { openiec61850_model_rename_log_controls(&raw mut *model, &raw const log, 1, 8192) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$LG$new$LogRef"),
        AccessResult::Success(Data::VisibleString(b"D/LLN0$journal"))
    );
    let report = OpenIec61850VariableRename {
        source: identity(b"LLN0$RP$r"),
        destination: identity(b"LLN0$RP$new"),
    };
    assert_eq!(
        unsafe {
            openiec61850_model_rename_report_controls(&raw mut *model, &raw const report, 1, 8192)
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        read(&model, b"LLN0$RP$new$RptID"),
        AccessResult::Success(Data::VisibleString(b"persistent-id"))
    );
    assert_eq!(
        read(&model, b"LLN0$RP$new$ConfRev"),
        AccessResult::Success(Data::Unsigned(10))
    );
    assert_eq!(model.result, vec![0xaa]);
}
