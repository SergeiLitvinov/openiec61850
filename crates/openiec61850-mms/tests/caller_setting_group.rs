//! Typed no-heap setting storage and the lifecycle shared with the owned server.
use openiec61850_mms::server::{setting_group::*, *};
const TYPE: &[u8] = &[0x85, 1, 16];
const VALUES: [CallerMmsValueSeed<'static>; 4] = [
    CallerMmsValueSeed {
        encoded_value: &[0x85, 1, 10],
        encoded_type: TYPE,
    },
    CallerMmsValueSeed {
        encoded_value: &[0x85, 1, 11],
        encoded_type: TYPE,
    },
    CallerMmsValueSeed {
        encoded_value: &[0x85, 1, 20],
        encoded_type: TYPE,
    },
    CallerMmsValueSeed {
        encoded_value: &[0x85, 1, 21],
        encoded_type: TYPE,
    },
];
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 1,
};
const OTHER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 2,
};
#[test]
fn private_edit_confirm_and_activation_share_original_generation_and_values() {
    let mut bytes = [[0; 16]; 4];
    let mut working_bytes = [[0; 16]; 2];
    let mut values = initialize_caller_values(
        &VALUES,
        bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut working = initialize_caller_values(
        &VALUES[..2],
        working_bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut core = CallerSettingGroup::attach(
        &mut values,
        &mut working,
        2,
        1,
        CallerSettingGroupLimits {
            edit_timeout: 10,
            ..CallerSettingGroupLimits::default()
        },
    )
    .unwrap();
    core.select_edit(OWNER, 2, 0).unwrap();
    assert!(core.select_edit(OTHER, 1, 1).is_err());
    assert_eq!(core.read_edit(OTHER, 0, 1), None);
    core.write(OWNER, 0, &[0x85, 1, 30], 1).unwrap();
    assert_eq!(
        core.committed(2).unwrap().encoded(0),
        Some([0x85, 1, 20].as_slice())
    );
    assert!(!core.disconnect(OTHER));
    core.confirm_edit(OWNER, 2).unwrap();
    assert_eq!(core.read_edit(OWNER, 0, 2), None);
    let mut rejected = |_: u16, _: CallerSettingValues<'_, '_, '_>| Err::<(), u16>(9);
    assert!(core.activate(2, 3, &mut rejected).is_err());
    assert_eq!(core.state().active_group(), 1);
    let mut calls = 0;
    let mut accepted = |group: u16, v: CallerSettingValues<'_, '_, '_>| {
        calls += 1;
        assert_eq!(group, 2);
        assert_eq!(v.encoded(0), Some([0x85, 1, 30].as_slice()));
        Ok::<(), u16>(())
    };
    core.activate(2, 4, &mut accepted).unwrap();
    assert_eq!(calls, 1);
    assert_eq!(core.state().active_group(), 2);
    assert_eq!(core.state().last_activation_time(), 4);
    core.select_edit(OWNER, 1, 5).unwrap();
    assert_eq!(core.wake_at(5), Some(15));
    assert!(core.write(OWNER, 0, &[0x85, 1, 1], 15).is_err());
    assert_eq!(core.read_edit(OWNER, 0, 14), None);
    core.select_edit(OTHER, 1, 16).unwrap();
    assert!(!core.disconnect(OWNER));
    assert!(core.disconnect(OTHER));
}
#[test]
fn late_committed_capacity_failure_preserves_every_value_and_edit() {
    let mut a = [0; 16];
    let mut b = [0; 16];
    let mut c = [0; 16];
    let mut d = [0; 3];
    let mut scratch = [[0; 16]; 2];
    let mut values = initialize_caller_values(
        &VALUES,
        [
            a.as_mut_slice(),
            b.as_mut_slice(),
            c.as_mut_slice(),
            d.as_mut_slice(),
        ],
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut working = initialize_caller_values(
        &VALUES[..2],
        scratch.each_mut().map(<[u8; 16]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut core = CallerSettingGroup::attach(
        &mut values,
        &mut working,
        2,
        1,
        CallerSettingGroupLimits::default(),
    )
    .unwrap();
    core.select_edit(OWNER, 2, 0).unwrap();
    core.write(OWNER, 0, &[0x85, 1, 31], 1).unwrap();
    core.write(OWNER, 1, &[0x85, 2, 0, 128], 1).unwrap();
    assert!(core.confirm_edit(OWNER, 2).is_err());
    assert_eq!(
        core.committed(2).unwrap().encoded(0),
        Some([0x85, 1, 20].as_slice())
    );
    assert_eq!(
        core.committed(2).unwrap().encoded(1),
        Some([0x85, 1, 21].as_slice())
    );
    assert!(core.current_edit(2).is_some());
    assert!(core.write(OWNER, 0, &[0x83, 1, 0], 3).is_err());
    assert_eq!(core.read_edit(OWNER, 0, 3), Some([0x85, 1, 31].as_slice()));
    core.write(OWNER, 1, &[0x85, 1, 32], 3).unwrap();
    core.confirm_edit(OWNER, 4).unwrap();
    assert_eq!(
        core.committed(2).unwrap().encoded(0),
        Some([0x85, 1, 31].as_slice())
    );
}
#[test]
fn typed_value_initializer_recovers_all_storage_on_late_schema_or_capacity_failure() {
    for mode in 0..2 {
        let mut seeds = VALUES;
        let mut memory = [[0xa5; 16]; 4];
        if mode == 0 {
            seeds[3].encoded_type = &[0x83, 0];
        } else {
            seeds[3].encoded_value = &[0x85, 20];
        }
        let err = initialize_caller_values(
            &seeds,
            memory.each_mut().map(<[u8; 16]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap_err();
        let (buffers, _) = err.into_parts();
        assert!(buffers.iter().all(|b| b.iter().all(|v| *v == 0xa5)));
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep original model capacity, application refusal and successful retry together"
)]
fn model_activation_preflights_all_values_before_application_and_preserves_failed_state() {
    use openiec61850_mms::{
        data::*,
        variable_access::{ObjectName, type_description::*},
    };
    let items: [&[u8]; 7] = [
        b"LLN0$SG$S$v",
        b"LLN0$SE$S$v",
        b"LLN0$SP$SGCB$NumOfSG",
        b"LLN0$SP$SGCB$ActSG",
        b"LLN0$SP$SGCB$EditSG",
        b"LLN0$SP$SGCB$CnfEdit",
        b"LLN0$SP$SGCB$LActTm",
    ];
    let types = [
        BorrowedTypeDescription::Integer(16),
        BorrowedTypeDescription::Integer(16),
        BorrowedTypeDescription::Unsigned(8),
        BorrowedTypeDescription::Unsigned(8),
        BorrowedTypeDescription::Unsigned(8),
        BorrowedTypeDescription::Boolean,
        BorrowedTypeDescription::UtcTime,
    ];
    let mut enc_types = [[0; 32]; 7];
    let mut enc_values = [[0; 32]; 7];
    let mut type_lengths = [0; 7];
    let mut value_lengths = [0; 7];
    for i in 0..7 {
        type_lengths[i] = encode_type_into(
            BorrowedType::from_node(&types[i]),
            TypeLimits::default(),
            &mut enc_types[i],
        )
        .unwrap();
        let v = match i {
            0 | 1 => BorrowedData::Integer(10),
            2 => BorrowedData::Unsigned(2),
            3 => BorrowedData::Unsigned(1),
            4 => BorrowedData::Unsigned(0),
            5 => BorrowedData::Boolean(false),
            _ => BorrowedData::UtcTime(&[0, 0, 0, 0, 0, 0, 0, 0x60]),
        };
        value_lengths[i] =
            encode_data_into_with_limits(v, DataLimits::default(), &mut enc_values[i]).unwrap();
    }
    let names = items.map(|item_id| ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id,
    });
    let declarations = core::array::from_fn::<_, 7, _>(|i| CallerMmsVariableSeed {
        name: names[i],
        encoded_value: &enc_values[i][..value_lengths[i]],
        encoded_type: &enc_types[i][..type_lengths[i]],
        writable: false,
    });
    let mut memory = [[0; 32]; 7];
    let mut index = 0;
    let buffers = memory.each_mut().map(|b| {
        let length = if index == 0 { 3 } else { 32 };
        index += 1;
        &mut b[..length]
    });
    let mut rows = initialize_caller_model(
        &declarations,
        buffers,
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let bindings = [CallerSettingBinding {
        committed: names[0],
        editable: names[1],
        encoded_type: declarations[0].encoded_type,
    }];
    let roles = [
        CallerSettingAttribute::Number,
        CallerSettingAttribute::Active,
        CallerSettingAttribute::Edit,
        CallerSettingAttribute::Confirm,
        CallerSettingAttribute::LastActivation,
    ];
    let attrs = core::array::from_fn::<_, 5, _>(|i| CallerSettingAttributeSeed {
        role: roles[i],
        name: names[i + 2],
        encoded_type: declarations[i + 2].encoded_type,
    });
    let group_seeds = [VALUES[0], VALUES[2]];
    let seed = CallerSettingGroupSeed {
        bindings: &bindings,
        attributes: &attrs,
        groups: &group_seeds,
        working: &group_seeds[..1],
        active_group: 1,
    };
    let mut committed_bytes = [[0; 16]; 2];
    let mut private_bytes = [[0; 16]; 1];
    let mut values = initialize_caller_values(
        &group_seeds,
        committed_bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut working = initialize_caller_values(
        &group_seeds[..1],
        private_bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut installed = seed
        .install(
            &model,
            &mut values,
            &mut working,
            TypeLimits::default(),
            CallerSettingGroupLimits::default(),
        )
        .unwrap();
    installed.core_mut().select_edit(OWNER, 2, 0).unwrap();
    installed
        .core_mut()
        .write(OWNER, 0, &[0x85, 2, 0, 128], 1)
        .unwrap();
    installed.core_mut().confirm_edit(OWNER, 2).unwrap();
    let mut calls = 0;
    let mut accept = |_: u16, _: CallerSettingValues<'_, '_, '_>| {
        calls += 1;
        Ok::<(), u16>(())
    };
    assert!(matches!(
        installed.activate_in_model::<3, _>(
            &mut model,
            2,
            3,
            [1; 8],
            TypeLimits::default(),
            &mut accept
        ),
        Err(CallerSettingActivationError::Model(_))
    ));
    assert_eq!(calls, 0);
    assert_eq!(installed.core().state().active_group(), 1);
    assert_eq!(model.get(names[0]).unwrap().encoded(), [0x85, 1, 10]);
    installed.core_mut().select_edit(OWNER, 2, 4).unwrap();
    installed
        .core_mut()
        .write(OWNER, 0, &[0x85, 1, 30], 5)
        .unwrap();
    installed.core_mut().confirm_edit(OWNER, 6).unwrap();
    let mut refuse = |_: u16, _: CallerSettingValues<'_, '_, '_>| Err::<(), u16>(19);
    assert!(
        installed
            .activate_in_model::<3, _>(&mut model, 2, 7, [2; 8], TypeLimits::default(), &mut refuse)
            .is_err()
    );
    assert_eq!(installed.activation_time(), [0, 0, 0, 0, 0, 0, 0, 0x60]);
    assert_eq!(model.get(names[0]).unwrap().encoded(), [0x85, 1, 10]);
    assert_eq!(installed.core().state().active_group(), 1);
    let mut accept = |_: u16, _: CallerSettingValues<'_, '_, '_>| Ok::<(), u16>(());
    installed
        .activate_in_model::<3, _>(&mut model, 2, 8, [3; 8], TypeLimits::default(), &mut accept)
        .unwrap();
    assert_eq!(model.get(names[0]).unwrap().encoded(), [0x85, 1, 30]);
    assert_eq!(
        model.get(names[3]).unwrap().value().unwrap(),
        BorrowedData::Unsigned(2)
    );
    assert_eq!(
        model.get(names[6]).unwrap().value().unwrap(),
        BorrowedData::UtcTime(&[3; 8])
    );
}
