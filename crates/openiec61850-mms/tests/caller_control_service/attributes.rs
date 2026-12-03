//! No inferred parent values: disclose original CO schemas only after full preflight.
use super::*;
use openiec61850_mms::server::control_service::{
    ControlGroupAttributesAccess, ControlGroupAttributesPolicy,
};
#[derive(Default)]
struct Policy {
    parent: usize,
    leaves: usize,
    deny_parent: bool,
    deny_leaf: Option<usize>,
}
impl CallerMmsModelDirectoryPolicy for Policy {
    fn authorize_variable_attributes(
        &mut self,
        request: CallerMmsVariableAttributesAccess<'_>,
    ) -> bool {
        self.leaves += 1;
        assert_eq!(request.request.association, 17);
        self.deny_leaf != Some(request.model_index)
    }
}
impl ControlGroupAttributesPolicy for Policy {
    fn authorize_control_attributes(&mut self, request: ControlGroupAttributesAccess<'_>) -> bool {
        self.parent += 1;
        assert_eq!(request.oper, OPER);
        assert_eq!(request.sources, &[0, 2, 3]);
        !self.deny_parent
    }
}
fn request() -> CallerMmsVariableAttributesRequest<'static> {
    CallerMmsVariableAttributesRequest {
        invoke_id: 9,
        name: name(b"CSWI1$CO$Pos"),
        association: 17,
    }
}
#[test]
fn aggregate_schema_preflight_and_original_leaf_permissions() {
    groups::with_group([ControlModel::DirectEnhanced; 2], |model, group| {
        let mut output = [0xa5; 1024];
        let mut policy = Policy::default();
        let length = group
            .encode_control_attributes(
                model,
                request(),
                CallerMmsVariableAttributesLimits::default(),
                &mut policy,
                &mut output,
            )
            .unwrap()
            .unwrap();
        assert_eq!((policy.parent, policy.leaves), (1, 3));
        assert!(model.get(request().name).is_none());
        for capacity in 0..length {
            let mut policy = Policy::default();
            let mut output = [0xa5; 1024];
            assert!(
                group
                    .encode_control_attributes(
                        model,
                        request(),
                        CallerMmsVariableAttributesLimits::default(),
                        &mut policy,
                        &mut output[..capacity]
                    )
                    .is_err()
            );
            assert_eq!((policy.parent, policy.leaves), (0, 0));
            assert_eq!(output, [0xa5; 1024]);
        }
        for (deny_parent, deny_leaf, expected) in [(true, None, (1, 0)), (false, Some(3), (1, 3))] {
            let mut policy = Policy {
                deny_parent,
                deny_leaf,
                ..Default::default()
            };
            let mut output = [0xa5; 1024];
            assert_eq!(
                group.encode_control_attributes(
                    model,
                    request(),
                    CallerMmsVariableAttributesLimits::default(),
                    &mut policy,
                    &mut output
                ),
                Err(ControlServiceError::AccessDenied)
            );
            assert_eq!((policy.parent, policy.leaves), expected);
            assert_eq!(output, [0xa5; 1024]);
        }
        assert_eq!(group.control(0).unwrap().state(), ControlState::Idle);
    });
}
#[test]
fn metadata_delegates_leaves_and_refuses_missing_original_schema() {
    groups::with_group([ControlModel::SelectBeforeOperate; 2], |model, group| {
        let mut policy = Policy::default();
        let mut output = [0xa5; 1024];
        for name in [OPER, MODEL, name(b"CSWI9$CO$Pos")] {
            assert_eq!(
                group.encode_control_attributes(
                    model,
                    CallerMmsVariableAttributesRequest { name, ..request() },
                    CallerMmsVariableAttributesLimits::default(),
                    &mut policy,
                    &mut output
                ),
                Ok(None)
            );
        }
        assert_eq!(
            group.encode_control_attributes(
                model,
                request(),
                CallerMmsVariableAttributesLimits::default(),
                &mut policy,
                &mut output
            ),
            Err(ControlServiceError::Schema)
        );
        assert_eq!((policy.parent, policy.leaves), (0, 0));
        assert_eq!(output, [0xa5; 1024]);
    });
}

#[test]
fn repeated_discovery_rechecks_permissions_and_current_aggregate_limits() {
    groups::with_group([ControlModel::DirectEnhanced; 2], |model, group| {
        let mut output = [0xa5; 1024];
        let mut policy = Policy::default();
        let length = group
            .encode_control_attributes(
                model,
                request(),
                CallerMmsVariableAttributesLimits::default(),
                &mut policy,
                &mut output,
            )
            .unwrap()
            .unwrap();
        let original = output;
        // Previously successful preflight must not retain disclosure permission.
        for deny in [true, false, true, false] {
            output.fill(0xa5);
            policy.deny_parent = deny;
            let reply = group.encode_control_attributes(
                model,
                request(),
                CallerMmsVariableAttributesLimits::default(),
                &mut policy,
                &mut output,
            );
            if deny {
                assert_eq!(reply, Err(ControlServiceError::AccessDenied));
                assert_eq!(output, [0xa5; 1024]);
            } else {
                assert_eq!(reply, Ok(Some(length)));
                assert_eq!(output, original);
            }
        }
        for types in [
            TypeLimits {
                max_nodes: 10,
                ..Default::default()
            },
            TypeLimits {
                max_depth: 2,
                ..Default::default()
            },
            TypeLimits {
                max_pdu_size: length - 1,
                ..Default::default()
            },
        ] {
            output.fill(0xa5);
            let mut policy = Policy::default();
            assert!(
                group
                    .encode_control_attributes(
                        model,
                        request(),
                        CallerMmsVariableAttributesLimits {
                            types,
                            ..Default::default()
                        },
                        &mut policy,
                        &mut output
                    )
                    .is_err()
            );
            assert_eq!((policy.parent, policy.leaves), (0, 0));
            assert_eq!(output, [0xa5; 1024]);
        }
    });
}
#[test]
fn immediate_activation_ignores_quality_but_preserves_fraction() {
    for (fraction, quality) in [(0, 0), (0, 0x0a), (0, 0x80), (0, 0xff), (1, 0x0a)] {
        fixture(ControlModel::Direct, |model| {
            let (mut value, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut service = endpoint(
                ControlModel::Direct,
                model,
                &mut value,
                &mut origin,
                &mut selection,
                &mut accepted,
                &mut info,
            );
            let mut encoded = [0; 256];
            let length = command(&mut encoded, true, 1, 0, 0);
            encoded[length - 1] = quality;
            encoded[length - 2] = fraction;
            let mut policy = super::Policy {
                allow: true,
                calls: 0,
            };
            let calls = Cell::new(0);
            let mut handler = |_: CallerControlOperation<'_>| {
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut output = [0; 512];
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&encoded[..length]),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut output,
            )
            .unwrap();
            assert_eq!(calls.get(), usize::from(fraction == 0));
            if fraction == 0 {
                assert_eq!(service.state(), ControlState::Idle);
            } else {
                assert!(matches!(
                    service.state(),
                    ControlState::Scheduled { operate_at: 20, .. }
                ));
            }
        });
    }
}
