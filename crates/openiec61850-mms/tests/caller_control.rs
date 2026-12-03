//! Queued caller-control mapping and schema-ordered payload scenarios.
use openiec61850_mms::{caller_ied::control::*, data::*, variable_access::type_description::*};
#[test]
fn control_mapping_is_class_specific_and_capacity_rejection_preserves_every_byte() {
    let reference = CallerControlReference::new("LD0/CSWI1.Pos").unwrap();
    let mut item = [0xa5; 64];
    assert_eq!(
        reference
            .attribute_into(CallerControlAttribute::Model, 64, &mut item)
            .unwrap()
            .item(),
        "CSWI1$CF$Pos$ctlModel"
    );
    assert_eq!(
        reference
            .attribute_into(CallerControlAttribute::Operate, 64, &mut item)
            .unwrap()
            .item(),
        "CSWI1$CO$Pos$Oper"
    );
    let mut short = [0xa5; 4];
    assert!(
        reference
            .attribute_into(CallerControlAttribute::Cancel, 64, &mut short)
            .is_err()
    );
    assert_eq!(short, [0xa5; 4]);
    let before = item;
    assert!(
        reference
            .attribute_into(CallerControlAttribute::Select, 4, &mut item)
            .is_err()
    );
    assert_eq!(item, before);
    assert!(CallerControlReference::new("LD0/CSWI1").is_err());
    for (wire, model) in [
        (1, ControlModel::DirectNormal),
        (2, ControlModel::SboNormal),
        (3, ControlModel::DirectEnhanced),
        (4, ControlModel::SboEnhanced),
    ] {
        assert_eq!(ControlModel::from_wire(wire), Ok(model));
    }
    assert_eq!(ControlModel::from_wire(0), Err(CallerControlError::Model));
    assert_eq!(ControlModel::from_wire(5), Err(CallerControlError::Model));
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn control_payload_uses_peer_field_order_and_rejects_before_touching_caller_regions() {
    let boolean = BorrowedTypeDescription::Boolean;
    let integer = BorrowedTypeDescription::Integer(8);
    let unsigned = BorrowedTypeDescription::Unsigned(8);
    let octets = BorrowedTypeDescription::OctetString(-64);
    let time = BorrowedTypeDescription::UtcTime;
    let check = BorrowedTypeDescription::BitString(2);
    let origin_fields = [
        BorrowedTypeComponent {
            name: Some(b"orCat"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"orIdent"),
            description: BorrowedType::from_node(&octets),
        },
    ];
    let origin_node =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&origin_fields));
    let components = [
        BorrowedTypeComponent {
            name: Some(b"origin"),
            description: BorrowedType::from_node(&origin_node),
        },
        BorrowedTypeComponent {
            name: Some(b"Test"),
            description: BorrowedType::from_node(&boolean),
        },
        BorrowedTypeComponent {
            name: Some(b"ctlVal"),
            description: BorrowedType::from_node(&boolean),
        },
        BorrowedTypeComponent {
            name: Some(b"T"),
            description: BorrowedType::from_node(&time),
        },
        BorrowedTypeComponent {
            name: Some(b"ctlNum"),
            description: BorrowedType::from_node(&unsigned),
        },
        BorrowedTypeComponent {
            name: Some(b"Check"),
            description: BorrowedType::from_node(&check),
        },
        BorrowedTypeComponent {
            name: Some(b"operTm"),
            description: BorrowedType::from_node(&time),
        },
    ];
    let schema =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let command = CallerControlCommand {
        value: BorrowedData::Boolean(true),
        origin: ControlOrigin {
            category: 3,
            identifier: b"application",
        },
        timestamp: [1; 8],
        operate_at: Some([2; 8]),
        test: false,
        checks: ControlChecks::new(true, false),
    };
    let mut output = [0xa5; 512];
    let payload = command
        .payload_into(
            CallerControlAttribute::Operate,
            BorrowedType::from_node(&schema),
            255,
            false,
            TypeLimits::default(),
            DataLimits::default(),
            &mut output,
        )
        .unwrap();
    assert_eq!(payload.attribute(), CallerControlAttribute::Operate);
    let BorrowedData::Structure(values) = payload.value() else {
        panic!()
    };
    let result: Vec<_> = values.iter().collect();
    let BorrowedData::Structure(origin_value) = result[0] else {
        panic!()
    };
    assert_eq!(
        origin_value.iter().collect::<Vec<_>>(),
        [
            BorrowedData::Integer(3),
            BorrowedData::OctetString(b"application")
        ]
    );
    assert_eq!(result[2], BorrowedData::Boolean(true));
    assert_eq!(result[3], BorrowedData::UtcTime(&[1; 8]));
    assert_eq!(result[4], BorrowedData::Unsigned(255));
    assert_eq!(result[6], BorrowedData::UtcTime(&[2; 8]));
    let invalid = CallerControlCommand {
        value: BorrowedData::Unsigned(1),
        ..command
    };
    let mut untouched = [0xa5; 512];
    assert_eq!(
        invalid
            .payload_into(
                CallerControlAttribute::Operate,
                BorrowedType::from_node(&schema),
                1,
                false,
                TypeLimits::default(),
                DataLimits::default(),
                &mut untouched
            )
            .unwrap_err(),
        CallerControlError::Value
    );
    assert_eq!(untouched, [0xa5; 512]);
    let schema_without_time =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components[..6]));
    assert_eq!(
        command
            .payload_into(
                CallerControlAttribute::Operate,
                BorrowedType::from_node(&schema_without_time),
                1,
                false,
                TypeLimits::default(),
                DataLimits::default(),
                &mut untouched
            )
            .unwrap_err(),
        CallerControlError::TimeActivation
    );
    assert_eq!(untouched, [0xa5; 512]);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn control_readonly_and_small_payload_storage_reject_without_writes() {
    let boolean = BorrowedTypeDescription::Boolean;
    let integer = BorrowedTypeDescription::Integer(8);
    let unsigned = BorrowedTypeDescription::Unsigned(8);
    let octets = BorrowedTypeDescription::OctetString(-64);
    let time = BorrowedTypeDescription::UtcTime;
    let origin_fields = [
        BorrowedTypeComponent {
            name: Some(b"orCat"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"orIdent"),
            description: BorrowedType::from_node(&octets),
        },
    ];
    let origin_schema =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&origin_fields));
    let fields = [
        BorrowedTypeComponent {
            name: Some(b"ctlVal"),
            description: BorrowedType::from_node(&boolean),
        },
        BorrowedTypeComponent {
            name: Some(b"origin"),
            description: BorrowedType::from_node(&origin_schema),
        },
        BorrowedTypeComponent {
            name: Some(b"ctlNum"),
            description: BorrowedType::from_node(&unsigned),
        },
        BorrowedTypeComponent {
            name: Some(b"T"),
            description: BorrowedType::from_node(&time),
        },
        BorrowedTypeComponent {
            name: Some(b"Test"),
            description: BorrowedType::from_node(&boolean),
        },
    ];
    let schema = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let command = CallerControlCommand {
        value: BorrowedData::Boolean(true),
        origin: ControlOrigin {
            category: 3,
            identifier: b"app",
        },
        timestamp: [1; 8],
        operate_at: None,
        test: false,
        checks: ControlChecks::new(false, false),
    };
    let mut short = [0xa5; 4];
    assert_eq!(
        command
            .payload_into(
                CallerControlAttribute::Select,
                BorrowedType::from_node(&schema),
                1,
                false,
                TypeLimits::default(),
                DataLimits::default(),
                &mut short
            )
            .unwrap_err(),
        CallerControlError::ReadOnly
    );
    assert_eq!(short, [0xa5; 4]);
    assert_eq!(
        command
            .payload_into(
                CallerControlAttribute::Operate,
                BorrowedType::from_node(&schema),
                1,
                false,
                TypeLimits::default(),
                DataLimits::default(),
                &mut short
            )
            .unwrap_err(),
        CallerControlError::Capacity
    );
    assert_eq!(short, [0xa5; 4]);
    for attribute in [
        CallerControlAttribute::SelectWithValue,
        CallerControlAttribute::Cancel,
    ] {
        let mut output = [0xa5; 256];
        let payload = command
            .payload_into(
                attribute,
                BorrowedType::from_node(&schema),
                1,
                true,
                TypeLimits::default(),
                DataLimits::default(),
                &mut output,
            )
            .unwrap();
        let BorrowedData::Structure(values) = payload.value() else {
            panic!()
        };
        assert_eq!(values.iter().nth(3), Some(BorrowedData::UtcTime(&[0; 8])));
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn enhanced_termination_correlates_exact_object_origin_number_and_preserves_negative_details() {
    use openiec61850_mms::variable_access::{information_report::*, *};
    let boolean = BorrowedTypeDescription::Boolean;
    let integer = BorrowedTypeDescription::Integer(8);
    let unsigned = BorrowedTypeDescription::Unsigned(8);
    let octets = BorrowedTypeDescription::OctetString(-64);
    let time = BorrowedTypeDescription::UtcTime;
    let origin_fields = [
        BorrowedTypeComponent {
            name: Some(b"orCat"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"orIdent"),
            description: BorrowedType::from_node(&octets),
        },
    ];
    let origin_schema =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&origin_fields));
    let fields = [
        BorrowedTypeComponent {
            name: Some(b"ctlVal"),
            description: BorrowedType::from_node(&boolean),
        },
        BorrowedTypeComponent {
            name: Some(b"origin"),
            description: BorrowedType::from_node(&origin_schema),
        },
        BorrowedTypeComponent {
            name: Some(b"ctlNum"),
            description: BorrowedType::from_node(&unsigned),
        },
        BorrowedTypeComponent {
            name: Some(b"T"),
            description: BorrowedType::from_node(&time),
        },
        BorrowedTypeComponent {
            name: Some(b"Test"),
            description: BorrowedType::from_node(&boolean),
        },
    ];
    let schema = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let kind = BorrowedType::from_node(&schema);
    let oper = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"CSWI1$CO$Pos$Oper",
    };
    let origin = ControlOrigin {
        category: 3,
        identifier: b"app",
    };
    let binding = CallerTerminationBinding::new(
        oper,
        kind,
        origin,
        17,
        TypeLimits::default(),
        DataLimits::default(),
    )
    .unwrap();
    let command = CallerControlCommand {
        value: BorrowedData::Boolean(true),
        origin,
        timestamp: [1; 8],
        operate_at: None,
        test: false,
        checks: ControlChecks::new(false, false),
    };
    let mut output = [0xa5; 512];
    let payload = command
        .payload_into(
            CallerControlAttribute::Operate,
            kind,
            17,
            false,
            TypeLimits::default(),
            DataLimits::default(),
            &mut output,
        )
        .unwrap();
    let variables = [BorrowedVariableSpecification {
        name: oper,
        alternate_access: None,
    }];
    let results = [BorrowedAccessResult::Success(payload.value())];
    let positive = BorrowedInformationReport {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
            &variables,
        )),
        results: BorrowedAccessResults::from_slice(&results),
    };
    assert_eq!(
        binding.correlate(positive),
        Ok(Some(CommandTermination::Success))
    );
    let mut timed_fields = fields.to_vec();
    timed_fields.push(BorrowedTypeComponent {
        name: Some(b"operTm"),
        description: BorrowedType::from_node(&time),
    });
    let timed_schema =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&timed_fields));
    let timed_kind = BorrowedType::from_node(&timed_schema);
    let timed_binding = CallerTerminationBinding::new(
        oper,
        timed_kind,
        origin,
        17,
        TypeLimits::default(),
        DataLimits::default(),
    )
    .unwrap();
    for (at, expected) in [
        ([0, 0, 0, 1, 0, 0, 0, 0], None),
        ([0, 0, 0, 0, 0, 0, 1, 0], None),
        (
            [0, 0, 0, 0, 0, 0, 0, 0x40],
            Some(CommandTermination::Success),
        ),
    ] {
        let mut encoded = [0; 512];
        let echo = CallerControlCommand {
            operate_at: Some(at),
            ..command
        }
        .payload_into(
            CallerControlAttribute::Operate,
            timed_kind,
            17,
            false,
            TypeLimits::default(),
            DataLimits::default(),
            &mut encoded,
        )
        .unwrap();
        let values = [BorrowedAccessResult::Success(echo.value())];
        assert_eq!(
            timed_binding.correlate(BorrowedInformationReport {
                results: BorrowedAccessResults::from_slice(&values),
                ..positive
            }),
            Ok(expected)
        );
    }
    let different_number = CallerTerminationBinding::new(
        oper,
        kind,
        origin,
        18,
        TypeLimits::default(),
        DataLimits::default(),
    )
    .unwrap();
    assert_eq!(different_number.correlate(positive), Ok(None));
    let different_origin = CallerTerminationBinding::new(
        oper,
        kind,
        ControlOrigin {
            category: 3,
            identifier: b"other",
        },
        17,
        TypeLimits::default(),
        DataLimits::default(),
    )
    .unwrap();
    assert_eq!(different_origin.correlate(positive), Ok(None));
    let error_variable = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b"LastApplError"),
        alternate_access: None,
    }];
    let error_origin = [BorrowedData::Integer(3), BorrowedData::OctetString(b"app")];
    let error_fields = [
        BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos$Oper"),
        BorrowedData::Integer(-23),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&error_origin)),
        BorrowedData::Unsigned(17),
        BorrowedData::Integer(99),
    ];
    let errors = [BorrowedAccessResult::Success(BorrowedData::Structure(
        BorrowedDataValues::from_slice(&error_fields),
    ))];
    let negative = BorrowedInformationReport {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
            &error_variable,
        )),
        results: BorrowedAccessResults::from_slice(&errors),
    };
    assert_eq!(
        binding.correlate(negative),
        Ok(Some(CommandTermination::Failure {
            error: -23,
            additional_cause: 99
        }))
    );
    assert_eq!(different_number.correlate(negative), Ok(None));
    assert_eq!(different_origin.correlate(negative), Ok(None));
    for reverse in [false, true] {
        let mut both_variables = [variables[0], error_variable[0]];
        let mut both_results = [results[0], errors[0]];
        if reverse {
            both_variables.reverse();
            both_results.reverse();
        }
        assert_eq!(
            binding.correlate(BorrowedInformationReport {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &both_variables
                )),
                results: BorrowedAccessResults::from_slice(&both_results)
            }),
            Ok(Some(CommandTermination::Failure {
                error: -23,
                additional_cause: 99
            }))
        );
    }
    let mut conflicting_fields = error_fields;
    conflicting_fields[4] = BorrowedData::Integer(100);
    let conflicts = [
        errors[0],
        BorrowedAccessResult::Success(BorrowedData::Structure(BorrowedDataValues::from_slice(
            &conflicting_fields,
        ))),
    ];
    assert_eq!(
        binding.correlate(BorrowedInformationReport {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &[error_variable[0]; 2]
            )),
            results: BorrowedAccessResults::from_slice(&conflicts)
        }),
        Err(CallerControlError::TerminationConflict)
    );
    let failures = [BorrowedAccessResult::Failure(3)];
    assert_eq!(
        binding.correlate(BorrowedInformationReport {
            results: BorrowedAccessResults::from_slice(&failures),
            ..positive
        }),
        Ok(None)
    );
    let malformed_count = [results[0], results[0]];
    assert_eq!(
        binding.correlate(BorrowedInformationReport {
            results: BorrowedAccessResults::from_slice(&malformed_count),
            ..positive
        }),
        Err(CallerControlError::Value)
    );
    let named = BorrowedInformationReport {
        variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
        ..positive
    };
    assert_eq!(binding.correlate(named), Ok(None));
}
