use super::*;
use crate::OPENIEC61850_STATUS_OK;
use openiec61850_mms::{
    data::{Data, encode_data},
    variable_access::{
        AccessResult, ObjectName, VariableAccess, VariableSpecification, WriteRequest, WriteResult,
        decode_write_response, encode_write_request,
        type_description::{TypeDescription, TypeLimits, encode_type},
    },
};
use openiec61850_server::fixed_model::{FixedModelLimits, StaticProcessVariable};
use std::ptr;
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn model() -> Box<OpenIec61850Model> {
    let mut owned = Vec::new();
    for (item, value, kind) in [
        (
            "LLN0$SP$SGCB$NumOfSG",
            Data::Unsigned(2),
            TypeDescription::Unsigned(8),
        ),
        (
            "LLN0$SP$SGCB$ActSG",
            Data::Unsigned(1),
            TypeDescription::Unsigned(8),
        ),
        (
            "LLN0$SP$SGCB$EditSG",
            Data::Unsigned(0),
            TypeDescription::Unsigned(8),
        ),
        (
            "LLN0$SP$SGCB$CnfEdit",
            Data::Boolean(false),
            TypeDescription::Boolean,
        ),
        (
            "LLN0$SP$SGCB$LActTm",
            Data::UtcTime(&[0, 0, 0, 0, 0, 0, 0, 0x60]),
            TypeDescription::UtcTime,
        ),
        (
            "LLN0$SG$Cfg$v",
            Data::Integer(10),
            TypeDescription::Integer(16),
        ),
        (
            "LLN0$SE$Cfg$v",
            Data::Integer(10),
            TypeDescription::Integer(16),
        ),
    ] {
        let mut bytes = Vec::new();
        encode_data(&value, &mut bytes).unwrap();
        let mut schema = Vec::new();
        encode_type(&kind, TypeLimits::default(), &mut schema).unwrap();
        owned.push((item.as_bytes().to_vec(), bytes, schema));
    }
    let variables: Vec<_> = owned
        .iter()
        .map(|(item, bytes, schema)| StaticProcessVariable {
            domain: b"D",
            item,
            encoded_value: bytes,
            encoded_type: schema,
            encoded_triggers: &[],
            remote_writable: true,
        })
        .collect();
    Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::from_static_process_variables(
            b"v",
            b"m",
            b"r",
            &variables,
            FixedModelLimits::default(),
        )
        .unwrap(),
        result: Vec::new(),
    })
}
fn row(
    bindings: &[OpenIec61850SettingBinding],
    values: &[OpenIec61850Bytes],
) -> OpenIec61850StaticSettingGroup {
    OpenIec61850StaticSettingGroup {
        domain: span(b"D"),
        item: span(b"LLN0$SP$SGCB"),
        bindings: bindings.as_ptr(),
        binding_count: bindings.len(),
        values: values.as_ptr(),
        value_count: values.len(),
        group_count: 2,
        active_group: 2,
        limits: OpenIec61850SettingLimits {
            max_groups: 64,
            max_settings_per_group: 4096,
            max_value_octets: 1024,
            max_total_octets: 4096,
            edit_timeout: 60000,
        },
    }
}
unsafe extern "C" fn activate(
    context: *mut c_void,
    group: u16,
    values: *const OpenIec61850Bytes,
    count: usize,
) -> u16 {
    assert_eq!(group, 1);
    assert_eq!(count, 1);
    let value = unsafe { *values };
    assert_eq!(unsafe { borrowed(value.data, value.length) }, &[0x85, 1, 3]);
    unsafe {
        *context.cast::<usize>() += 1;
    }
    0
}
fn read(model: &OpenIec61850Model) -> AccessResult<'_> {
    model.model.read_local(&VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"D",
            item_id: b"LLN0$SG$Cfg$v",
        },
        alternate_access: None,
    })
}
#[test]
fn copies_groups_and_preserves_handler_after_duplicate_rejection() {
    use openiec61850_server::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
    let mut model = model();
    model
        .model
        .data_sets_mut()
        .define_static("D/LLN0$settings".into(), vec!["D/LLN0$SG$Cfg$v".into()])
        .unwrap();
    model
        .model
        .add_report_control(
            b"D",
            b"LLN0$RP$r",
            ReportConfig {
                report_id: "settings".into(),
                data_set: "D/LLN0$settings".into(),
                class: ReportClass::Unbuffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    let mut calls = 0usize;
    let activation = OpenIec61850SettingActivation {
        callback: Some(activate),
        context: (&raw mut calls).cast(),
    };
    let bindings = [OpenIec61850SettingBinding {
        committed: span(b"D/LLN0$SG$Cfg$v"),
        editable: span(b"D/LLN0$SE$Cfg$v"),
    }];
    let mut first = vec![0x85, 1, 3];
    let mut second = vec![0x85, 1, 7];
    let values = [span(&first), span(&second)];
    let row = row(&bindings, &values);
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                &raw const row,
                1,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                &raw const row,
                1,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    first.fill(0);
    second.fill(0);
    drop(first);
    drop(second);
    assert_eq!(calls, 0);
    assert_eq!(read(&model), AccessResult::Success(Data::Integer(7)));
    let mut request = Vec::new();
    encode_write_request(
        1,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"LLN0$SP$SGCB$ActSG",
            }]),
            values: vec![Data::Unsigned(1)],
        },
        &mut request,
    )
    .unwrap();
    let response = model.model.dispatch(&request).unwrap();
    assert_eq!(
        decode_write_response(&response).unwrap().1,
        [WriteResult::Success]
    );
    assert_eq!(calls, 1);
    assert_eq!(read(&model), AccessResult::Success(Data::Integer(3)));
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live destination exercises rejection and recovery without resetting state"
)]
fn rejects_nested_aliases_bad_shapes_limits_and_failed_batches_atomically() {
    let mut model = model();
    let mut calls = 0usize;
    let activation = OpenIec61850SettingActivation {
        callback: Some(activate),
        context: (&raw mut calls).cast(),
    };
    let bindings = [OpenIec61850SettingBinding {
        committed: span(b"D/LLN0$SG$Cfg$v"),
        editable: span(b"D/LLN0$SE$Cfg$v"),
    }];
    let values = [span(&[0x85, 1, 3]), span(&[0x85, 1, 7])];
    let good = row(&bindings, &values);
    let alias = OpenIec61850Bytes {
        data: (&raw mut *model).cast(),
        length: 1,
    };
    let no_callback = OpenIec61850SettingActivation {
        callback: None,
        ..activation
    };
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                &raw const good,
                1,
                &raw const no_callback,
                8192,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let unaligned = good.bindings.cast::<u8>().wrapping_add(1).cast();
    for bad in [
        OpenIec61850StaticSettingGroup {
            bindings: unaligned,
            ..good
        },
        OpenIec61850StaticSettingGroup {
            domain: alias,
            ..good
        },
        OpenIec61850StaticSettingGroup {
            bindings: alias.data.cast(),
            ..good
        },
        OpenIec61850StaticSettingGroup {
            values: alias.data.cast(),
            ..good
        },
        OpenIec61850StaticSettingGroup {
            active_group: 0,
            ..good
        },
        OpenIec61850StaticSettingGroup {
            value_count: 1,
            ..good
        },
        OpenIec61850StaticSettingGroup {
            limits: OpenIec61850SettingLimits {
                max_groups: 65,
                ..good.limits
            },
            ..good
        },
    ] {
        assert_eq!(
            unsafe {
                openiec61850_model_apply_static_settings(
                    &raw mut *model,
                    &raw const bad,
                    1,
                    &raw const activation,
                    8192,
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    let nested_values = [alias, values[1]];
    let nested_bindings = [OpenIec61850SettingBinding {
        committed: alias,
        ..bindings[0]
    }];
    for bad in [
        OpenIec61850StaticSettingGroup {
            values: nested_values.as_ptr(),
            ..good
        },
        OpenIec61850StaticSettingGroup {
            bindings: nested_bindings.as_ptr(),
            ..good
        },
    ] {
        assert_eq!(
            unsafe {
                openiec61850_model_apply_static_settings(
                    &raw mut *model,
                    &raw const bad,
                    1,
                    &raw const activation,
                    8192,
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    let context_alias = OpenIec61850SettingActivation {
        context: alias.data.cast_mut().cast(),
        ..activation
    };
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                &raw const good,
                1,
                &raw const context_alias,
                8192,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                &raw const good,
                1,
                ptr::null(),
                8192,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                &raw const good,
                1,
                &raw const activation,
                1,
            )
        },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                &raw const good,
                65,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                [good, good].as_ptr(),
                2,
                [activation, activation].as_ptr(),
                8192,
            )
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(read(&model), AccessResult::Success(Data::Integer(10)));
    assert_eq!(calls, 0);
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                ptr::null(),
                0,
                ptr::null(),
                8192,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_settings(
                &raw mut *model,
                &raw const good,
                1,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_OK
    );
}
