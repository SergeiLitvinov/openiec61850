//! Borrowed tables fit static device storage and compare whole original type schemas.
use super::*;
#[path = "plan/startup.rs"]
mod startup;
fn table(mode: ControlModel, schemas: &mut [[u8; 512]; 4]) -> [ControlBindingPlanAttribute<'_>; 4] {
    let role = if mode == ControlModel::SelectBeforeOperate {
        ControlBindingRole::Select
    } else {
        ControlBindingRole::SelectWithValue
    };
    let text = BorrowedTypeDescription::VisibleString(-129);
    let mut lengths = [0; 4];
    for (index, bytes) in schemas.iter_mut().enumerate() {
        let schema = match index {
            1 => &INTEGER,
            2 if role == ControlBindingRole::Select => &text,
            _ => &SCHEMA,
        };
        lengths[index] = encode_type_into(
            BorrowedType::from_node(schema),
            TypeLimits::default(),
            bytes,
        )
        .unwrap();
    }
    let [a, b, c, d] = schemas;
    [
        ControlBindingPlanAttribute {
            role: ControlBindingRole::Operate,
            name: OPER,
            encoded_type: &a[..lengths[0]],
        },
        ControlBindingPlanAttribute {
            role: ControlBindingRole::Model,
            name: MODEL,
            encoded_type: &b[..lengths[1]],
        },
        ControlBindingPlanAttribute {
            role,
            name: if role == ControlBindingRole::Select {
                SBO
            } else {
                SBOW
            },
            encoded_type: &c[..lengths[2]],
        },
        ControlBindingPlanAttribute {
            role: ControlBindingRole::Cancel,
            name: CANCEL,
            encoded_type: &d[..lengths[3]],
        },
    ]
}
#[test]
fn immutable_plan_checks_full_schemas_and_original_endpoint_without_heap() {
    for mode in [
        ControlModel::SelectBeforeOperate,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let mut schemas = [[0; 512]; 4];
        let table = table(mode, &mut schemas);
        let plan =
            ControlBindingPlan::attach(&table, mode, ControlBindingPlanLimits::default()).unwrap();
        fixture(mode, |model| {
            let mut references = [0xa5; 128];
            if mode == ControlModel::SelectBeforeOperate {
                assert!(matches!(
                    plan.bind(model, &mut references),
                    Err(ControlBindingPlanError::TargetSchema(
                        ControlBindingRole::Model | ControlBindingRole::Select
                    ))
                ));
            } else {
                // The root fixture intentionally leaves CF.ctlModel without explicit schema.
                assert!(matches!(
                    plan.bind(model, &mut references),
                    Err(ControlBindingPlanError::TargetSchema(
                        ControlBindingRole::Model
                    ))
                ));
            }
            assert_eq!(references, [0xa5; 128]);
        });
    }
}
#[test]
fn typed_target_plans_bind_all_four_modes_and_do_not_borrow_the_plan_owner() {
    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let mut schemas = [[0; 512]; 4];
        let all = table(mode, &mut schemas);
        let direct = [all[0], all[1], all[3]];
        let declarations = if matches!(mode, ControlModel::Direct | ControlModel::DirectEnhanced) {
            &direct[..]
        } else {
            &all[..]
        };
        let mut bytes = [[0; 512]; 4];
        let mut index = 0;
        let mut rows = bytes.each_mut().map(|bytes| {
            let row = all[index];
            index += 1;
            let length = match row.role {
                ControlBindingRole::Model => encode_data_into_with_limits(
                    BorrowedData::Integer(match mode {
                        ControlModel::Direct => 1,
                        ControlModel::SelectBeforeOperate => 2,
                        ControlModel::DirectEnhanced => 3,
                        ControlModel::SelectBeforeOperateEnhanced => 4,
                    }),
                    DataLimits::default(),
                    bytes,
                )
                .unwrap(),
                ControlBindingRole::Select => encode_data_into_with_limits(
                    BorrowedData::VisibleString(b""),
                    DataLimits::default(),
                    bytes,
                )
                .unwrap(),
                _ => command(bytes, false, 0, 0, 0),
            };
            CallerMmsVariable::new(
                row.name,
                CallerMmsValue::attach(
                    if row.role == ControlBindingRole::Select {
                        &mut bytes[..length]
                    } else {
                        bytes
                    },
                    length,
                    Some(decode_type_borrowed(row.encoded_type, TypeLimits::default()).unwrap()),
                    DataLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap(),
                false,
            )
        });
        let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        let mut references = [0; 128];
        let binding = {
            let plan =
                ControlBindingPlan::attach(declarations, mode, ControlBindingPlanLimits::default())
                    .unwrap();
            plan.bind(&model, &mut references).unwrap()
        };
        assert_eq!(binding.oper, OPER);
        assert_eq!(binding.model, MODEL);
        assert_eq!(binding.oper_reference, "LD0/CSWI1$CO$Pos$Oper");
        if mode == ControlModel::SelectBeforeOperate {
            assert_eq!(model.get(SBO).unwrap().capacity(), 2);
            let (mut value, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut endpoint = CallerMmsControlService::new(
                binding,
                &model,
                CallerControlObject::new(
                    ControlPolicy {
                        model: mode,
                        ..ControlPolicy::default()
                    },
                    &mut value,
                    &mut origin,
                ),
                ControlServiceBuffers {
                    selection: &mut selection,
                    accepted: &mut accepted,
                    information: &mut info,
                },
                ControlServiceLimits::default(),
                ControlFailureProfile { error: 1 },
            )
            .unwrap();
            let mut short_names = [0xa5; 1];
            assert!(matches!(
                endpoint.copy_binding_names_into(&mut short_names),
                Err(ControlServiceError::Capacity { .. })
            ));
            assert_eq!(endpoint.oper_name(), OPER);
            let mut retained_names = [0xa5; 512];
            let retained_start = retained_names.as_ptr().addr();
            endpoint
                .copy_binding_names_into(&mut retained_names)
                .unwrap();
            let ObjectName::DomainSpecific { domain_id, item_id } = endpoint.oper_name() else {
                panic!("registered control scope")
            };
            assert_eq!(endpoint.oper_name(), OPER);
            assert!(domain_id.as_ptr().addr() >= retained_start);
            assert!(item_id.as_ptr().addr() + item_id.len() <= retained_start + 512);
            let mut policy = Policy {
                allow: true,
                calls: 0,
            };
            let mut output = [0; 512];
            let length = dispatch(
                &mut endpoint,
                &mut model,
                SBO,
                None,
                OWNER,
                0,
                &mut policy,
                &mut |_: CallerControlOperation<'_>| panic!("SBO cannot actuate"),
                &mut output,
            )
            .unwrap()
            .unwrap();
            assert!(
                matches!(decode_read_response_borrowed(&output[..length]).unwrap().1.iter().next(),Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(token))) if token==binding.selection_token)
            );
            assert_eq!(
                model.get(SBO).unwrap().value().unwrap(),
                BorrowedData::VisibleString(b"")
            );
        }
        assert_eq!(
            binding.sbo.is_some(),
            mode == ControlModel::SelectBeforeOperate
        );
        assert_eq!(
            binding.sbow.is_some(),
            mode == ControlModel::SelectBeforeOperateEnhanced
        );
    }
}
#[test]
fn source_role_type_and_aggregate_quotas_are_checked_at_attach() {
    let mut schemas = [[0; 512]; 4];
    let table = table(ControlModel::SelectBeforeOperateEnhanced, &mut schemas);
    let total = table
        .iter()
        .map(|row| {
            let ObjectName::DomainSpecific { domain_id, item_id } = row.name else {
                unreachable!()
            };
            domain_id.len() + item_id.len() + row.encoded_type.len()
        })
        .sum();
    assert!(
        ControlBindingPlan::attach(
            &table,
            ControlModel::SelectBeforeOperateEnhanced,
            ControlBindingPlanLimits {
                maximum_encoded_bytes: total,
                ..ControlBindingPlanLimits::default()
            }
        )
        .is_ok()
    );
    assert!(
        ControlBindingPlan::attach(
            &table,
            ControlModel::SelectBeforeOperateEnhanced,
            ControlBindingPlanLimits {
                maximum_encoded_bytes: total - 1,
                ..ControlBindingPlanLimits::default()
            }
        )
        .is_err()
    );
    for malformed in [
        [table[0], table[0], table[2], table[3]],
        [
            table[0],
            ControlBindingPlanAttribute {
                encoded_type: &[0xff],
                ..table[1]
            },
            table[2],
            table[3],
        ],
        [
            table[0],
            table[1],
            ControlBindingPlanAttribute {
                role: ControlBindingRole::Select,
                ..table[2]
            },
            table[3],
        ],
    ] {
        assert!(
            ControlBindingPlan::attach(
                &malformed,
                ControlModel::SelectBeforeOperateEnhanced,
                ControlBindingPlanLimits::default()
            )
            .is_err()
        );
    }
}
