//! Fresh table admission must recover resources after a late refusal and support retry.
use super::*;

fn installations(
    bytes: &mut [[[u8; 512]; 5]; 2],
    profiles: [ControlModel; 2],
) -> [ControlPlanInstallation<'_>; 2] {
    let mut index = 0;
    bytes
        .each_mut()
        .map(|[value, origin, selection, accepted, information]| {
            let mode = profiles[index];
            index += 1;
            ControlPlanInstallation {
                policy: ControlPolicy {
                    model: mode,
                    ..Default::default()
                },
                scheduled_value: value,
                scheduled_origin: origin,
                buffers: ControlServiceBuffers {
                    selection,
                    accepted,
                    information,
                },
                failure: ControlFailureProfile { error: 1 },
            }
        })
}

#[test]
fn whole_control_startup_recovers_late_failures_and_runs_original_sbo() {
    let profiles = [
        ControlModel::SelectBeforeOperate,
        ControlModel::SelectBeforeOperateEnhanced,
    ];
    let mut a_types = [[0; 512]; 4];
    let mut b_types = [[0; 512]; 4];
    let a = table(profiles[0], &mut a_types);
    let mut b = table(profiles[1], &mut b_types);
    for (attribute, name) in b.iter_mut().zip([
        name(b"CSWI2$CO$Pos$Oper"),
        name(b"CSWI2$CF$Pos$ctlModel"),
        name(b"CSWI2$CO$Pos$SBOw"),
        name(b"CSWI2$CO$Pos$Cancel"),
    ]) {
        attribute.name = name;
    }
    let plans = [
        ControlBindingPlan::attach(&a, profiles[0], ControlBindingPlanLimits::default()).unwrap(),
        ControlBindingPlan::attach(&b, profiles[1], ControlBindingPlanLimits::default()).unwrap(),
    ];
    let mut memory = [[0; 512]; 8];
    let mut index = 0;
    let mut rows = memory.each_mut().map(|bytes| {
        let i = index;
        index += 1;
        let attribute = [a, b][i / 4][i % 4];
        let length = match attribute.role {
            ControlBindingRole::Model => encode_data_into_with_limits(
                BorrowedData::Integer(if i < 4 { 2 } else { 4 }),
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
            attribute.name,
            CallerMmsValue::attach(
                bytes,
                length,
                Some(decode_type_borrowed(attribute.encoded_type, TypeLimits::default()).unwrap()),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            false,
        )
    });
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut retained = [[[0xa5; 512]; 5]; 2];
    let mut refs = [[0xcc; 128]; 2];
    let pointers = retained
        .each_ref()
        .map(|r| r.each_ref().map(|b| b.as_ptr()));
    // Late explicit policy failure must return both untouched retained-memory sets.
    let mut resources = installations(&mut retained, profiles);
    resources[1].policy.model = ControlModel::Direct;
    let mut failure = install_control_plans(
        &plans,
        &model,
        refs.each_mut().map(<[u8; 128]>::as_mut_slice),
        resources,
    )
    .err()
    .unwrap();
    assert_eq!(failure.index, 1);
    for (i, resource) in failure.installations.iter().enumerate() {
        assert_eq!(resource.scheduled_value.as_ptr(), pointers[i][0]);
        assert_eq!(resource.scheduled_origin.as_ptr(), pointers[i][1]);
        assert_eq!(resource.buffers.selection.as_ptr(), pointers[i][2]);
        assert_eq!(resource.buffers.accepted.as_ptr(), pointers[i][3]);
        assert_eq!(resource.buffers.information.as_ptr(), pointers[i][4]);
        assert!(resource.scheduled_value.iter().all(|b| *b == 0xa5));
        assert!(resource.buffers.information.iter().all(|b| *b == 0xa5));
    }
    failure.installations[1].policy.model = profiles[1];
    // A duplicate source must also recover all resources before endpoint publication.
    let duplicate = install_control_plans(
        &[plans[0], plans[0]],
        &model,
        failure.references,
        failure.installations,
    )
    .err()
    .unwrap();
    assert_eq!(duplicate.index, 1);
    let [first, second] = duplicate.references;
    let mut short = [0xcc; 1];
    let refused =
        install_control_plans(&plans, &model, [first, &mut short], duplicate.installations)
            .err()
            .unwrap();
    assert_eq!(refused.index, 1);
    assert!(matches!(
        refused.error,
        ControlBindingPlanError::Endpoint(ControlServiceError::Capacity { .. })
    ));
    let [first, _] = refused.references;
    let mut controls =
        install_control_plans(&plans, &model, [first, second], refused.installations).unwrap();
    assert!(controls.iter().all(|c| c.state() == ControlState::Idle));
    let mut policy = Policy {
        allow: true,
        calls: 0,
    };
    let mut output = [0; 512];
    dispatch(
        &mut controls[0],
        &mut model,
        SBO,
        None,
        OWNER,
        0,
        &mut policy,
        &mut |_: CallerControlOperation<'_>| panic!("select cannot actuate"),
        &mut output,
    )
    .unwrap();
    assert!(matches!(controls[0].state(), ControlState::Selected { .. }));
    assert_eq!(controls[1].state(), ControlState::Idle);
}

#[test]
fn empty_control_startup_uses_no_resources() {
    let mut rows = [];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    assert!(
        install_control_plans::<0>(&[], &model, [], [])
            .unwrap()
            .is_empty()
    );
}
