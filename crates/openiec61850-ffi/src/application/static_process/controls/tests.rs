use super::*;
use crate::OPENIEC61850_STATUS_OK;
use openiec61850_mms::{
    data::{Data, encode_data},
    variable_access::{
        ObjectName, ReadRequest, VariableAccess, WriteRequest, WriteResult, decode_write_response,
        encode_read_request, encode_write_request,
        type_description::{TypeComponent, TypeDescription},
    },
};
use openiec61850_server::fixed_model::{FixedModelLimits, FixedVariable};
use std::ptr;
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn command() -> Data<'static> {
    Data::Structure(vec![
        Data::Boolean(true),
        Data::Structure(vec![Data::Integer(1), Data::OctetString(b"operator")]),
        Data::Unsigned(7),
        Data::Boolean(false),
        Data::UtcTime(&[0; 8]),
        Data::UtcTime(&[0; 8]),
    ])
}
fn declarations(mode: u8) -> Vec<(FixedVariable, TypeDescription)> {
    let field = |name: &[u8], description| TypeComponent {
        name: Some(name.to_vec()),
        description,
    };
    let schema = TypeDescription::Structure(vec![
        field(b"ctlVal", TypeDescription::Boolean),
        field(
            b"origin",
            TypeDescription::Structure(vec![
                field(b"orCat", TypeDescription::Integer(8)),
                field(b"orIdent", TypeDescription::OctetString(-64)),
            ]),
        ),
        field(b"ctlNum", TypeDescription::Unsigned(8)),
        field(b"Test", TypeDescription::Boolean),
        field(b"T", TypeDescription::UtcTime),
        field(b"operTm", TypeDescription::UtcTime),
    ]);
    let mut declarations = Vec::new();
    let mut add = |item: &[u8], value, kind| {
        let mut encoded_value = Vec::new();
        encode_data(&value, &mut encoded_value).unwrap();
        declarations.push((
            FixedVariable {
                domain: b"D".to_vec(),
                item: item.to_vec(),
                encoded_value,
            },
            kind,
        ));
    };
    for item in [
        b"LLN0$CO$Pos$Oper".as_slice(),
        b"LLN0$CO$Pos$SBOw",
        b"LLN0$CO$Pos$Cancel",
    ] {
        add(item, command(), schema.clone());
    }
    add(
        b"LLN0$CO$Pos$SBO",
        Data::VisibleString(b""),
        TypeDescription::VisibleString(-128),
    );
    add(
        b"LLN0$CF$Pos$ctlModel",
        Data::Integer(i64::from(mode)),
        TypeDescription::Integer(8),
    );
    declarations
}
fn model(mode: u8) -> Box<OpenIec61850Model> {
    let mut model =
        FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap();
    model.add_variables(declarations(mode)).unwrap();
    Box::new(OpenIec61850Model {
        origin: None,
        model,
        result: vec![],
    })
}

#[test]
fn c_abi_recreates_removed_control_with_new_context() {
    use super::super::reconfiguration::{
        OpenIec61850VariableName, OpenIec61850VariableReplacement,
        openiec61850_model_add_variables, openiec61850_model_remove_controls,
    };
    use openiec61850_mms::variable_access::type_description::{TypeLimits, encode_type};

    let (mut old_calls, mut new_calls) = (0usize, 0usize);
    let mut model = model(1);
    let row = row(1);
    let install = |model: &mut OpenIec61850Model, calls: &mut usize| {
        let activation = OpenIec61850ControlActuation {
            callback: Some(actuate),
            context: std::ptr::from_mut(calls).cast(),
        };
        assert_eq!(
            unsafe {
                openiec61850_model_apply_static_controls(
                    model,
                    &raw const row,
                    1,
                    &raw const activation,
                    8192,
                )
            },
            OPENIEC61850_STATUS_OK
        );
    };
    install(&mut model, &mut old_calls);
    let base = OpenIec61850VariableName {
        domain: row.domain,
        item: row.item,
    };
    assert_eq!(
        unsafe { openiec61850_model_remove_controls(&raw mut *model, &raw const base, 1, 8192) },
        OPENIEC61850_STATUS_OK
    );
    assert_ne!(write(&mut model, b"LLN0$CO$Pos$Oper"), WriteResult::Success);
    let declarations = declarations(1);
    let types: Vec<_> = declarations
        .iter()
        .map(|(_, kind)| {
            let mut bytes = Vec::new();
            encode_type(kind, TypeLimits::default(), &mut bytes).unwrap();
            bytes
        })
        .collect();
    let mut rows: Vec<_> = declarations
        .iter()
        .zip(&types)
        .map(|((variable, _), kind)| OpenIec61850VariableReplacement {
            name: OpenIec61850VariableName {
                domain: span(&variable.domain),
                item: span(&variable.item),
            },
            encoded_value: span(&variable.encoded_value),
            encoded_type: span(kind),
        })
        .collect();
    rows.push(rows[0]);
    assert_ne!(
        unsafe {
            openiec61850_model_add_variables(&raw mut *model, rows.as_ptr(), rows.len(), 8192)
        },
        OPENIEC61850_STATUS_OK
    );
    rows.pop();
    assert_eq!(
        unsafe {
            openiec61850_model_add_variables(&raw mut *model, rows.as_ptr(), rows.len(), 8192)
        },
        OPENIEC61850_STATUS_OK
    );
    install(&mut model, &mut new_calls);
    assert_eq!(write(&mut model, b"LLN0$CO$Pos$Oper"), WriteResult::Success);
    assert_eq!((old_calls, new_calls), (0, 1));
}
fn row(mode: u8) -> OpenIec61850StaticControl {
    OpenIec61850StaticControl {
        domain: span(b"D"),
        item: span(b"LLN0$CO$Pos"),
        policy: OpenIec61850ControlPolicy {
            model: mode,
            selection_timeout: 10000,
            max_value_octets: 1024,
            max_origin_octets: 64,
            cancel_scheduled_on_disconnect: 1,
        },
    }
}
unsafe extern "C" fn actuate(
    context: *mut c_void,
    request: *const OpenIec61850ControlActuationRequest,
) -> u16 {
    let request = unsafe { &*request };
    assert_eq!(request.association, 0);
    assert_eq!(request.control_number, 7);
    assert_eq!(
        unsafe { borrowed(request.value.data, request.value.length) },
        &[0x83, 1, 0xff]
    );
    assert_eq!(
        unsafe { borrowed(request.origin.data, request.origin.length) },
        b"operator"
    );
    assert_eq!(
        (
            request.origin_category,
            request.test,
            request.interlock,
            request.synchrocheck
        ),
        (1, 0, 0, 0)
    );
    unsafe { *context.cast::<usize>() += 1 };
    0
}
fn write(model: &mut OpenIec61850Model, item: &[u8]) -> WriteResult {
    let mut wire = Vec::new();
    encode_write_request(
        1,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: item,
            }]),
            values: vec![command()],
        },
        &mut wire,
    )
    .unwrap();
    let response = model.model.dispatch(&wire).unwrap();
    decode_write_response(&response).unwrap().1.remove(0)
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one lifecycle per mode proves selection survives rejection and completion correlates"
)]
fn all_modes_use_borrowed_actuation_and_enhanced_completion() {
    for mode in 1..=4 {
        let mut model = model(mode);
        let mut calls = 0usize;
        let actuation = OpenIec61850ControlActuation {
            callback: Some(actuate),
            context: (&raw mut calls).cast(),
        };
        let row = row(mode);
        assert_eq!(
            unsafe {
                openiec61850_model_apply_static_controls(
                    &raw mut *model,
                    &raw const row,
                    1,
                    &raw const actuation,
                    8192,
                )
            },
            OPENIEC61850_STATUS_OK
        );
        assert_eq!(calls, 0);
        if mode == 2 {
            let mut wire = Vec::new();
            encode_read_request(
                1,
                &ReadRequest {
                    specification_with_result: false,
                    variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                        domain_id: b"D",
                        item_id: b"LLN0$CO$Pos$SBO",
                    }]),
                },
                &mut wire,
            )
            .unwrap();
            model.model.dispatch(&wire).unwrap();
        } else if mode == 4 {
            assert_eq!(write(&mut model, b"LLN0$CO$Pos$SBOw"), WriteResult::Success);
        }
        // Duplicate rejection must leave the original handler and selected state intact.
        let mut other_calls = 0usize;
        let other = OpenIec61850ControlActuation {
            context: (&raw mut other_calls).cast(),
            ..actuation
        };
        assert_eq!(
            unsafe {
                openiec61850_model_apply_static_controls(
                    &raw mut *model,
                    &raw const row,
                    1,
                    &raw const other,
                    8192,
                )
            },
            OPENIEC61850_STATUS_MALFORMED_INPUT
        );
        assert_eq!(write(&mut model, b"LLN0$CO$Pos$Oper"), WriteResult::Success);
        assert_eq!((calls, other_calls), (1, 0));
        if mode >= 3 {
            let alias = OpenIec61850Bytes {
                data: (&raw const *model).cast(),
                length: 1,
            };
            assert_eq!(
                unsafe { openiec61850_model_complete_control(&raw mut *model, alias, 0, 7, 1, 0) },
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                unsafe {
                    openiec61850_model_complete_control(
                        &raw mut *model,
                        span(b"D/LLN0$CO$Pos"),
                        0,
                        7,
                        1,
                        7,
                    )
                },
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                unsafe {
                    openiec61850_model_complete_control(
                        &raw mut *model,
                        span(b"D/LLN0$CO$Pos"),
                        1,
                        7,
                        1,
                        0,
                    )
                },
                OPENIEC61850_STATUS_INVALID_STATE
            );
            assert_eq!(
                unsafe {
                    openiec61850_model_complete_control(
                        &raw mut *model,
                        span(b"D/LLN0$CO$Pos"),
                        0,
                        8,
                        1,
                        0,
                    )
                },
                OPENIEC61850_STATUS_INVALID_STATE
            );
            assert_eq!(
                unsafe {
                    openiec61850_model_complete_control(
                        &raw mut *model,
                        span(b"D/LLN0$CO$Pos"),
                        0,
                        7,
                        2,
                        0,
                    )
                },
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            let success = u8::from(mode == 3);
            assert_eq!(
                unsafe {
                    openiec61850_model_complete_control(
                        &raw mut *model,
                        span(b"D/LLN0$CO$Pos"),
                        0,
                        7,
                        success,
                        if success == 1 { 0 } else { 7 },
                    )
                },
                OPENIEC61850_STATUS_OK
            );
            assert_eq!(
                unsafe {
                    openiec61850_model_complete_control(
                        &raw mut *model,
                        span(b"D/LLN0$CO$Pos"),
                        0,
                        7,
                        1,
                        0,
                    )
                },
                OPENIEC61850_STATUS_RESOURCE_LIMIT
            );
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one destination verifies all rejection boundaries and successful rollback retry"
)]
fn validates_extents_policies_callbacks_and_batch_rollback() {
    let mut model = model(1);
    let mut calls = 0usize;
    let activation = OpenIec61850ControlActuation {
        callback: Some(actuate),
        context: (&raw mut calls).cast(),
    };
    let good = row(1);
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                ptr::null(),
                1,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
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
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                (&raw const *model).cast(),
                1,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                &raw const good,
                1,
                (&raw const activation).cast::<u8>().wrapping_add(1).cast(),
                8192,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let alias = span(unsafe { std::slice::from_raw_parts((&raw const *model).cast(), 1) });
    for bad in [
        OpenIec61850StaticControl {
            domain: alias,
            ..good
        },
        OpenIec61850StaticControl {
            item: alias,
            ..good
        },
        OpenIec61850StaticControl {
            policy: OpenIec61850ControlPolicy {
                model: 0,
                ..good.policy
            },
            ..good
        },
        OpenIec61850StaticControl {
            policy: OpenIec61850ControlPolicy {
                selection_timeout: 0,
                ..good.policy
            },
            ..good
        },
        OpenIec61850StaticControl {
            policy: OpenIec61850ControlPolicy {
                max_value_octets: 0,
                ..good.policy
            },
            ..good
        },
        OpenIec61850StaticControl {
            policy: OpenIec61850ControlPolicy {
                max_origin_octets: 65,
                ..good.policy
            },
            ..good
        },
        OpenIec61850StaticControl {
            policy: OpenIec61850ControlPolicy {
                cancel_scheduled_on_disconnect: 2,
                ..good.policy
            },
            ..good
        },
    ] {
        assert_eq!(
            unsafe {
                openiec61850_model_apply_static_controls(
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
    for callback in [
        OpenIec61850ControlActuation {
            callback: None,
            ..activation
        },
        OpenIec61850ControlActuation {
            context: (&raw mut *model).cast(),
            ..activation
        },
    ] {
        assert_eq!(
            unsafe {
                openiec61850_model_apply_static_controls(
                    &raw mut *model,
                    &raw const good,
                    1,
                    &raw const callback,
                    8192,
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                (&raw const good).cast::<u8>().wrapping_add(1).cast(),
                1,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                &raw const good,
                129,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                &raw const good,
                1,
                &raw const activation,
                1,
            )
        },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    let rows = [
        good,
        OpenIec61850StaticControl {
            item: span(b"LLN0$CO$Missing"),
            ..good
        },
    ];
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                rows.as_ptr(),
                2,
                [activation; 2].as_ptr(),
                8192,
            )
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                &raw const good,
                1,
                &raw const activation,
                8192,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_controls(
                &raw mut *model,
                ptr::null(),
                0,
                ptr::null(),
                8192,
            )
        },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(calls, 0);
    assert_eq!(write(&mut model, b"LLN0$CO$Pos$Oper"), WriteResult::Success);
    assert_eq!(calls, 1);
}
