//! Retained CO lifecycle survives explicit publication/reengineering without a second runtime.
use super::*;
#[path = "reengineering/bindings.rs"]
mod bindings;
#[allow(
    dead_code,
    reason = "Shared connected-stack fixture also provides lifecycle helpers for other tests"
)]
pub(super) mod transport {
    include!("../support/borrowed_mms.rs");
    pub(crate) fn connected(test: impl FnOnce(&mut BorrowedMmsRunner<'_, '_>)) {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        test(&mut right);
    }
}
const OPERS: [ObjectName<'static>; 2] = [OPER, name(b"CSWI2$CO$Pos$Oper")];
const MODELS: [ObjectName<'static>; 2] = [MODEL, name(b"CSWI2$CF$Pos$ctlModel")];
pub(super) fn rows(
    storage: &mut [[u8; 256]; 4],
    second_mode: i64,
) -> [CallerMmsVariable<'static, 'static, '_>; 4] {
    rows_named(storage, second_mode, OPERS, MODELS)
}
fn rows_named<'memory>(
    storage: &'memory mut [[u8; 256]; 4],
    second_mode: i64,
    opers: [ObjectName<'static>; 2],
    models: [ObjectName<'static>; 2],
) -> [CallerMmsVariable<'static, 'static, 'memory>; 4] {
    let mut index = 0;
    storage.each_mut().map(|bytes| {
        let position = index;
        index += 1;
        let column = position % 2;
        let length = if column == 0 {
            command(bytes, false, 0, 0, 0)
        } else {
            encode_data_into_with_limits(
                BorrowedData::Integer(if position == 1 { 1 } else { second_mode }),
                DataLimits::default(),
                bytes,
            )
            .unwrap()
        };
        CallerMmsVariable::new(
            if column == 0 {
                opers[position / 2]
            } else {
                models[position / 2]
            },
            CallerMmsValue::attach(
                bytes,
                length,
                (column == 0).then_some(BorrowedType::from_node(&SCHEMA)),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            false,
        )
    })
}
pub(super) fn direct<'a>(
    index: usize,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    storage: &'a mut [[u8; 512]; 5],
) -> CallerMmsControlService<'static, 'a> {
    let [value, origin, selection, accepted, information] = storage;
    CallerMmsControlService::new(
        ControlBinding {
            oper: OPERS[index],
            model: MODELS[index],
            sbo: None,
            sbow: None,
            cancel: None,
            selection_token: b"",
            oper_reference: if index == 0 {
                "LD0/CSWI1$CO$Pos$Oper"
            } else {
                "LD0/CSWI2$CO$Pos$Oper"
            },
        },
        model,
        CallerControlObject::new(
            ControlPolicy {
                model: ControlModel::Direct,
                ..Default::default()
            },
            value,
            origin,
        ),
        ControlServiceBuffers {
            selection,
            accepted,
            information,
        },
        ControlServiceLimits::default(),
        ControlFailureProfile { error: -3 },
    )
    .unwrap()
}
#[test]
fn singleton_reengineering_after_real_publication_preserves_replay_guard_and_lineage() {
    transport::connected(|runner| {
        let (mut a, mut b) = ([[0; 256]; 4], [[0; 256]; 4]);
        let (mut old_rows, mut new_rows) = (rows(&mut a, 1), rows(&mut b, 1));
        let mut model =
            CallerMmsModel::attach(&mut old_rows, CallerMmsModelLimits::default()).unwrap();
        let mut candidate =
            CallerMmsModel::attach(&mut new_rows, CallerMmsModelLimits::default()).unwrap();
        let original = model.enable_versioning(501).unwrap();
        let mut storage = [[0; 512]; 5];
        let mut service = direct(0, &model, &mut storage);
        for namespace in [None, Some(501), Some(999)] {
            fixture(ControlModel::Direct, |other| {
                if let Some(namespace) = namespace {
                    other.enable_versioning(namespace).unwrap();
                }
                let lease = runner.engineering_lease().unwrap();
                assert_eq!(
                    service.rebind_drained(other, &[lease], 1),
                    Err(ControlServiceError::ModelIdentity)
                );
            });
        }
        let first = runner.engineering_lease().unwrap();
        let second = runner.engineering_lease().unwrap();
        assert_eq!(
            service.rebind_drained(&model, &[first, second], 1),
            Err(ControlServiceError::EngineeringSources)
        );
        let calls = Cell::new(0);
        let mut handler = |_: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        let mut policy = Policy {
            allow: true,
            calls: 0,
        };
        let (mut command_bytes, mut output) = ([0; 256], [0; 512]);
        let length = command(&mut command_bytes, true, 1, 0, 0);
        dispatch(
            &mut service,
            &mut model,
            OPER,
            Some(&command_bytes[..length]),
            OWNER,
            1,
            &mut policy,
            &mut handler,
            &mut output,
        )
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            service.rebind_drained(&model, &[], 1),
            Err(ControlServiceError::EngineeringSources)
        );
        let lease = runner.engineering_lease().unwrap();
        let published = model
            .publish_drained(&mut candidate, &[lease], &[], 1)
            .unwrap();
        assert_eq!(service.model_version(), Some(original));
        assert_eq!(
            dispatch(
                &mut service,
                &mut model,
                OPER,
                Some(&command_bytes[..length]),
                OWNER,
                2,
                &mut policy,
                &mut handler,
                &mut output
            ),
            Err(ControlServiceError::ModelIdentity)
        );
        let lease = runner.engineering_lease().unwrap();
        service.rebind_drained(&model, &[lease], 1).unwrap();
        assert_eq!(service.model_version(), Some(published));
        assert_eq!(
            dispatch(
                &mut service,
                &mut model,
                OPER,
                Some(&command_bytes[..length]),
                OWNER,
                2,
                &mut policy,
                &mut handler,
                &mut output
            ),
            Err(ControlServiceError::Control(
                ControlError::DuplicateControlNumber(1)
            ))
        );
        let token = service.information(OWNER).unwrap().token;
        service.acknowledge_information(token).unwrap();
        assert_eq!(calls.get(), 1);
        let length = command(&mut command_bytes, false, 2, 0, 0);
        dispatch(
            &mut service,
            &mut model,
            OPER,
            Some(&command_bytes[..length]),
            OWNER,
            3,
            &mut policy,
            &mut handler,
            &mut output,
        )
        .unwrap();
        assert_eq!(calls.get(), 2);
        let lease = runner.engineering_lease().unwrap();
        assert_eq!(
            service.rebind_drained(&candidate, &[lease], 1),
            Err(ControlServiceError::ModelIdentity)
        );
    });
}

#[test]
fn selected_control_requires_explicit_original_expiry_before_reengineering() {
    transport::connected(|runner| {
        fixture(ControlModel::SelectBeforeOperate, |model| {
            model.enable_versioning(504).unwrap();
            let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut service = endpoint(
                ControlModel::SelectBeforeOperate,
                model,
                &mut cv,
                &mut origin,
                &mut selection,
                &mut accepted,
                &mut info,
            );
            let mut policy = Policy {
                allow: true,
                calls: 0,
            };
            let mut handler =
                |_: CallerControlOperation<'_>| panic!("reengineering/expiry must not actuate");
            dispatch(
                &mut service,
                model,
                SBO,
                None,
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut [0; 512],
            )
            .unwrap();
            let selected = service.state();
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                service.reengineer_drained(
                    model,
                    groups::configuration(0, ControlModel::SelectBeforeOperate),
                    &[lease],
                    1
                ),
                Err(ControlServiceError::Control(ControlError::Busy))
            );
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                service.rebind_drained(model, &[lease], 1),
                Err(ControlServiceError::Control(ControlError::Busy))
            );
            assert_eq!(service.state(), selected);
            assert_eq!(service.poll(model, OWNER, 20, &mut handler).unwrap(), None);
            assert_eq!(service.state(), ControlState::Idle);
            let lease = runner.engineering_lease().unwrap();
            service.rebind_drained(model, &[lease], 1).unwrap();
        });
    });
}
#[test]
fn group_late_schema_refusal_preserves_all_bindings_then_reclaimed_rows_rebind_together() {
    transport::connected(|runner| {
        let (mut a, mut b) = ([[0; 256]; 4], [[0; 256]; 4]);
        let (mut old_rows, mut new_rows) = (rows(&mut a, 1), rows(&mut b, 3));
        let mut model =
            CallerMmsModel::attach(&mut old_rows, CallerMmsModelLimits::default()).unwrap();
        let mut candidate =
            CallerMmsModel::attach(&mut new_rows, CallerMmsModelLimits::default()).unwrap();
        let original = model.enable_versioning(502).unwrap();
        let (mut one, mut two) = ([[0; 512]; 5], [[0; 512]; 5]);
        let mut controls = [direct(0, &model, &mut one), direct(1, &model, &mut two)];
        let mut group =
            CallerMmsControlGroup::new(&model, &mut controls, ControlGroupLimits::default())
                .unwrap();
        let lease = runner.engineering_lease().unwrap();
        model
            .publish_drained(&mut candidate, &[lease], &[], 1)
            .unwrap();
        let lease = runner.engineering_lease().unwrap();
        assert_eq!(
            group.rebind_drained(&model, &[lease], 1),
            Err(ControlServiceError::Schema)
        );
        assert!(
            (0..group.len())
                .all(|index| group.control(index).unwrap().model_version() == Some(original))
        );
        // Reclaim the original rows, attach them as a fresh candidate, then publish again.
        let mut restored =
            CallerMmsModel::attach(candidate.into_rows(), CallerMmsModelLimits::default()).unwrap();
        let lease = runner.engineering_lease().unwrap();
        let current = model
            .publish_drained(&mut restored, &[lease], &[], 1)
            .unwrap();
        let lease = runner.engineering_lease().unwrap();
        group.rebind_drained(&model, &[lease], 1).unwrap();
        assert!(
            (0..group.len())
                .all(|index| group.control(index).unwrap().model_version() == Some(current))
        );
        assert_eq!(current.generation, 3);
    });
}

#[test]
fn enhanced_work_and_retained_information_refuse_reengineering_without_token_reset() {
    transport::connected(|runner| {
        fixture(ControlModel::DirectEnhanced, |model| {
            model.enable_versioning(503).unwrap();
            let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut service = endpoint(
                ControlModel::DirectEnhanced,
                model,
                &mut cv,
                &mut origin,
                &mut selection,
                &mut accepted,
                &mut info,
            );
            let mut policy = Policy {
                allow: true,
                calls: 0,
            };
            let mut handler = |_: CallerControlOperation<'_>| Ok::<(), u16>(());
            let (mut bytes, mut out) = ([0; 256], [0; 512]);
            let n = command(&mut bytes, true, 1, 0, 0);
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&bytes[..n]),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut out,
            )
            .unwrap();
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                service.rebind_drained(model, &[lease], 1),
                Err(ControlServiceError::Control(ControlError::Busy))
            );
            service
                .complete(
                    model,
                    OWNER,
                    1,
                    CommandTermination::Success,
                    BorrowedVariables::from_names(&[]),
                    BorrowedDataValues::from_slice(&[]),
                    &mut [],
                )
                .unwrap();
            let old = service.information(OWNER).unwrap().token;
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                service.reengineer_drained(
                    model,
                    groups::configuration(0, ControlModel::DirectEnhanced),
                    &[lease],
                    1
                ),
                Err(ControlServiceError::PendingInformation)
            );
            let lease = runner.engineering_lease().unwrap();
            assert_eq!(
                service.rebind_drained(model, &[lease], 1),
                Err(ControlServiceError::PendingInformation)
            );
            assert_eq!(service.information(OWNER).unwrap().token, old);
            service.acknowledge_information(old).unwrap();
            let lease = runner.engineering_lease().unwrap();
            service.rebind_drained(model, &[lease], 1).unwrap();
            let n = command(&mut bytes, false, 2, 0, 0);
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&bytes[..n]),
                OWNER,
                2,
                &mut policy,
                &mut handler,
                &mut out,
            )
            .unwrap();
            service
                .complete(
                    model,
                    OWNER,
                    2,
                    CommandTermination::Success,
                    BorrowedVariables::from_names(&[]),
                    BorrowedDataValues::from_slice(&[]),
                    &mut [],
                )
                .unwrap();
            let current = service.information(OWNER).unwrap().token;
            assert_ne!(current, old);
            assert_eq!(
                service.acknowledge_information(old),
                Err(ControlServiceError::Association)
            );
            assert_eq!(service.information(OWNER).unwrap().token, current);
        });
    });
}
