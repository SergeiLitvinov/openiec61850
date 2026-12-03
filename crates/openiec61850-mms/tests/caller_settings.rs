//! Queued shared caller SGCB response profile scenarios.
use openiec61850_mms::{
    caller_ied::settings::*,
    data::BorrowedData,
    variable_access::{BorrowedAccessResult, BorrowedAccessResults},
};

#[test]
fn selected_setting_schema_checks_width_and_complete_type_and_value_quotas() {
    use openiec61850_mms::{data::DataLimits, variable_access::type_description::*};
    let kind = BorrowedTypeDescription::Unsigned(8);
    let schema = CallerSettingValueSchema {
        description: BorrowedType::from_node(&kind),
        types: TypeLimits::default(),
        data: DataLimits::default(),
    };
    assert!(schema.accepts(BorrowedData::Unsigned(255)));
    assert!(!schema.accepts(BorrowedData::Unsigned(256)));
    assert!(!schema.accepts(BorrowedData::Integer(17)));
    let limited_type = CallerSettingValueSchema {
        types: TypeLimits {
            max_nodes: 0,
            ..schema.types
        },
        ..schema
    };
    assert!(!limited_type.accepts(BorrowedData::Unsigned(17)));
    let limited_value = CallerSettingValueSchema {
        data: DataLimits {
            max_values: 0,
            ..schema.data
        },
        ..schema
    };
    assert!(!limited_value.accepts(BorrowedData::Unsigned(17)));
    let invalid = BorrowedTypeDescription::Unsigned(0);
    assert!(
        !CallerSettingValueSchema {
            description: BorrowedType::from_node(&invalid),
            ..schema
        }
        .accepts(BorrowedData::Unsigned(17))
    );
}
#[test]
fn sgcb_status_retains_complete_core_fields_and_optional_reservation() {
    let values = [
        BorrowedAccessResult::Success(BorrowedData::Unsigned(3)),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(1)),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(2)),
        BorrowedAccessResult::Success(BorrowedData::Boolean(false)),
        BorrowedAccessResult::Success(BorrowedData::UtcTime(&[0xff; 8])),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(30)),
    ];
    let core =
        SettingGroupStatus::from_borrowed(BorrowedAccessResults::from_slice(&values[..5]), false)
            .unwrap();
    assert_eq!(core.number_of_groups, 3);
    assert_eq!(core.active_group, 1);
    assert_eq!(core.edit_group, 2);
    assert!(!core.confirm_edit);
    assert_eq!(core.last_activation, [0xff; 8]);
    assert_eq!(core.reservation_seconds, None);
    assert_eq!(
        SettingGroupStatus::from_borrowed(BorrowedAccessResults::from_slice(&values), true)
            .unwrap()
            .reservation_seconds,
        Some(30)
    );
    assert_eq!(
        SettingGroupStatus::from_borrowed(BorrowedAccessResults::from_slice(&values), false),
        Err(SettingGroupError::Count)
    );
}
#[test]
fn sgcb_status_rejects_width_range_and_access_failures_without_partial_publication() {
    let valid = [
        BorrowedAccessResult::Success(BorrowedData::Unsigned(3)),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(1)),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(0)),
        BorrowedAccessResult::Success(BorrowedData::Boolean(false)),
        BorrowedAccessResult::Success(BorrowedData::UtcTime(&[0; 8])),
    ];
    for (index, value, expected) in [
        (0, BorrowedData::Unsigned(0), SettingGroupError::Range),
        (1, BorrowedData::Unsigned(4), SettingGroupError::Range),
        (2, BorrowedData::Unsigned(4), SettingGroupError::Range),
        (
            0,
            BorrowedData::Unsigned(u64::MAX),
            SettingGroupError::Width,
        ),
        (3, BorrowedData::Unsigned(1), SettingGroupError::Type),
        (4, BorrowedData::UtcTime(&[0; 7]), SettingGroupError::Width),
    ] {
        let mut values = valid;
        values[index] = BorrowedAccessResult::Success(value);
        assert_eq!(
            SettingGroupStatus::from_borrowed(BorrowedAccessResults::from_slice(&values), false),
            Err(expected)
        );
    }
    for index in 0..5 {
        let mut values = valid;
        values[index] = BorrowedAccessResult::Failure(23);
        assert_eq!(
            SettingGroupStatus::from_borrowed(BorrowedAccessResults::from_slice(&values), false),
            Err(SettingGroupError::Denied(23))
        );
    }
    assert!(CallerSettingGroupReference::new("LD0/LLN0.SGCB").is_ok());
    for invalid in [
        "LD0/LLN0.sgcb",
        "LD0/LLN0.Other.SGCB",
        "LD0/LLN0",
        "LD0/LLN0$SP$SGCB",
    ] {
        assert!(CallerSettingGroupReference::new(invalid).is_err());
    }
}
