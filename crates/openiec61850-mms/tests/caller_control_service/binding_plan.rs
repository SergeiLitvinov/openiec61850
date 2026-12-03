//! Original model configuration is authoritative; no second table of CF/CO names is required.
use super::*;
#[test]
fn original_model_constructs_all_four_bindings_in_caller_reference_storage() {
    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        fixture(mode, |model| {
            let expected = binding(mode);
            let required = expected.oper_reference.len();
            for capacity in 0..required {
                let mut references = [0xa5; 128];
                assert!(
                    matches!(ControlBinding::from_model(model,OPER,&mut references[..capacity],ControlServiceLimits::default()),Err(ControlServiceError::Capacity{required:needed}) if needed==required)
                );
                assert_eq!(references, [0xa5; 128]);
            }
            let mut references = [0xa5; 128];
            let (resolved, derived) = ControlBinding::from_model(
                model,
                OPER,
                &mut references,
                ControlServiceLimits::default(),
            )
            .unwrap();
            assert_eq!(derived, mode);
            assert_eq!(resolved.oper, expected.oper);
            assert_eq!(resolved.model, expected.model);
            assert_eq!(resolved.sbo, expected.sbo);
            assert_eq!(resolved.sbow, expected.sbow);
            assert_eq!(resolved.cancel, expected.cancel);
            assert_eq!(resolved.oper_reference, expected.oper_reference);
            assert_eq!(resolved.selection_token, expected.selection_token);
            assert_eq!(
                resolved.selection_token.as_ptr(),
                resolved.oper_reference.as_ptr()
            );
            let (mut value, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut service = CallerMmsControlService::new(
                resolved,
                model,
                CallerControlObject::new(
                    ControlPolicy {
                        model: derived,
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
                ControlFailureProfile { error: -3 },
            )
            .unwrap();
            let mut encoded = [0; 256];
            let length = command(&mut encoded, true, 9, 0, 0);
            let mut policy = Policy {
                allow: true,
                calls: 0,
            };
            let calls = Cell::new(0);
            let mut actuator = |_: CallerControlOperation<'_>| {
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut output = [0; 512];
            if mode == ControlModel::SelectBeforeOperate {
                dispatch(
                    &mut service,
                    model,
                    SBO,
                    None,
                    OWNER,
                    0,
                    &mut policy,
                    &mut actuator,
                    &mut output,
                )
                .unwrap();
            }
            if mode == ControlModel::SelectBeforeOperateEnhanced {
                dispatch(
                    &mut service,
                    model,
                    SBOW,
                    Some(&encoded[..length]),
                    OWNER,
                    0,
                    &mut policy,
                    &mut actuator,
                    &mut output,
                )
                .unwrap();
            }
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&encoded[..length]),
                OWNER,
                1,
                &mut policy,
                &mut actuator,
                &mut output,
            )
            .unwrap();
            assert_eq!(calls.get(), 1);
            assert_eq!(&references[required..], &[0xa5; 128][required..]);
        });
    }
}
#[test]
fn unknown_or_noncontrol_targets_do_not_create_references() {
    fixture(ControlModel::Direct, |model| {
        for target in [
            MODEL,
            STATUS,
            name(b"CSWI9$CO$Pos$Oper"),
            ObjectName::VmdSpecific(b"Oper"),
        ] {
            let mut references = [0xa5; 128];
            assert!(matches!(
                ControlBinding::from_model(
                    model,
                    target,
                    &mut references,
                    ControlServiceLimits::default()
                ),
                Err(ControlServiceError::Schema)
            ));
            assert_eq!(references, [0xa5; 128]);
        }
    });
}
#[test]
fn source_ctlmodel_and_malformed_paths_are_validated_before_reference_publication() {
    fixture(ControlModel::Direct, |model| {
        for configured in [0, 5, -1] {
            model
                .update_process_atomic(&[CallerMmsWrite {
                    name: MODEL,
                    value: BorrowedData::Integer(configured),
                }])
                .unwrap();
            let mut references = [0xa5; 128];
            assert!(matches!(
                ControlBinding::from_model(
                    model,
                    OPER,
                    &mut references,
                    ControlServiceLimits::default()
                ),
                Err(ControlServiceError::Schema)
            ));
            assert_eq!(references, [0xa5; 128]);
        }
        model
            .update_process_atomic(&[CallerMmsWrite {
                name: MODEL,
                value: BorrowedData::Integer(4),
            }])
            .unwrap();
        let mut references = [0; 128];
        let (resolved, derived) = ControlBinding::from_model(
            model,
            OPER,
            &mut references,
            ControlServiceLimits::default(),
        )
        .unwrap();
        assert_eq!(derived, ControlModel::SelectBeforeOperateEnhanced);
        assert_eq!(resolved.sbow, Some(SBOW));
        assert_eq!(resolved.sbo, None);
    });
    for (domain_id, item_id) in [
        (&b"LD0"[..], &b"CSWI1$CO$Oper"[..]),
        (b"LD0", b"CSWI1$CO$$Pos$Oper"),
        (b"\xff", b"CSWI1$CO$Pos$Oper"),
        (b"LD/0", b"CSWI1$CO$Pos$Oper"),
    ] {
        let target = ObjectName::DomainSpecific { domain_id, item_id };
        let mut value = [0; 256];
        let length = command(&mut value, false, 0, 0, 0);
        let mut rows = [CallerMmsVariable::new(
            target,
            CallerMmsValue::attach(
                &mut value,
                length,
                Some(BorrowedType::from_node(&SCHEMA)),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            false,
        )];
        let attached = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default());
        if domain_id == b"\xff" {
            assert!(attached.is_err());
            continue;
        }
        let model = attached.unwrap();
        let mut references = [0xa5; 128];
        assert!(matches!(
            ControlBinding::from_model(
                &model,
                target,
                &mut references,
                ControlServiceLimits::default()
            ),
            Err(ControlServiceError::Schema)
        ));
        assert_eq!(references, [0xa5; 128]);
    }
}
