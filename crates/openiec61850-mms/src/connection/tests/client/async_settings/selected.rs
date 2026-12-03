//! Selected paths and bound multi-root retention use the actual owned wire codecs.
use super::*;
use crate::{
    ied::{DataSelection, asynchronous::SettingMetadataSnapshotLimits},
    variable_access::{AlternateAccess, AlternateAccessStep, type_description::TypeComponent},
};
use std::cell::RefCell;

fn root(name: &str) -> DataReference {
    DataReference::parse(name, "SE".parse().unwrap(), 129).unwrap()
}
fn array_schema() -> TypeDescription {
    TypeDescription::Array {
        count: 3,
        element: Box::new(TypeDescription::Structure(vec![TypeComponent {
            name: Some(b"flag".to_vec()),
            description: TypeDescription::Boolean,
        }])),
    }
}
#[derive(Default)]
struct Peer {
    selected: u64,
    metadata: usize,
    reads: usize,
    writes: usize,
    malformed: bool,
    scalar_elements: bool,
    expected: Vec<DataSelection>,
}
impl Peer {
    fn root_type(&self, item: &[u8]) -> TypeDescription {
        if item.ends_with(b"$set") {
            if self.scalar_elements {
                TypeDescription::Array {
                    count: 3,
                    element: Box::new(TypeDescription::Boolean),
                }
            } else {
                array_schema()
            }
        } else if item.ends_with(b"$profile") {
            TypeDescription::Structure(vec![TypeComponent {
                name: Some(b"flag".to_vec()),
                description: TypeDescription::Boolean,
            }])
        } else {
            TypeDescription::Boolean
        }
    }
    fn respond(&mut self, server: &mut MmsConnection<Pipe>, wire: &[u8]) {
        if let Ok((id, name)) = type_description::decode_request(wire, TypeLimits::default()) {
            self.metadata += 1;
            let ObjectName::DomainSpecific { item_id, .. } = name else {
                panic!("root metadata");
            };
            let mut out = Vec::new();
            type_description::encode_response(
                id,
                &VariableAttributes {
                    deletable: false,
                    description: self.root_type(item_id),
                },
                TypeLimits::default(),
                &mut out,
            )
            .unwrap();
            send(server, &out);
        } else if let Ok((id, request)) = decode_read_request(wire) {
            let results =
                if let VariableAccess::ListOfVariableSpecifications(specs) = request.variables {
                    assert_eq!(specs, [self.expected[self.reads].specification()]);
                    self.reads += 1;
                    let mut count = None;
                    if self.scalar_elements {
                        count = match specs[0].alternate_access {
                            Some(AlternateAccess::IndexRange {
                                number_of_elements, ..
                            }) => Some(number_of_elements),
                            Some(AlternateAccess::AllElements) => Some(3),
                            _ => None,
                        };
                    }
                    if let Some(AlternateAccess::Path(steps)) = &specs[0].alternate_access {
                        count = steps.iter().find_map(|step| match step {
                            AlternateAccessStep::IndexRange {
                                number_of_elements, ..
                            } => Some(*number_of_elements),
                            AlternateAccessStep::AllElements => Some(3),
                            _ => None,
                        });
                    }
                    vec![AccessResult::Success(if self.malformed {
                        Data::Unsigned(8)
                    } else if let Some(count) = count {
                        Data::Array(vec![Data::Boolean(true); count as usize])
                    } else {
                        Data::Boolean(true)
                    })]
                } else {
                    vec![
                        AccessResult::Success(Data::Unsigned(2)),
                        AccessResult::Success(Data::Unsigned(1)),
                        AccessResult::Success(Data::Unsigned(self.selected)),
                        AccessResult::Success(Data::Boolean(false)),
                        AccessResult::Success(Data::UtcTime(&[0; 8])),
                    ]
                };
            send(server, &read_response(id, results));
        } else {
            let (id, request) = decode_write_request(wire).unwrap();
            match request.variables {
                VariableAccess::ListOfVariableSpecifications(specs) => {
                    assert_eq!(specs, [self.expected[self.writes].specification()]);
                    self.writes += 1;
                    assert!(matches!(
                        request.values[0],
                        Data::Boolean(true) | Data::Array(_)
                    ));
                }
                VariableAccess::ListOfVariables(names) => {
                    let ObjectName::DomainSpecific { item_id, .. } = names[0] else {
                        panic!("SGCB");
                    };
                    if item_id.ends_with(b"$EditSG") {
                        let Data::Unsigned(group) = request.values[0] else {
                            panic!("group");
                        };
                        self.selected = group;
                    } else {
                        assert!(item_id.ends_with(b"$CnfEdit"));
                    }
                }
                VariableAccess::VariableListName(_) => panic!("named selected access"),
            }
            let mut out = Vec::new();
            encode_write_response(id, &[WriteResult::Success], &mut out);
            send(server, &out);
        }
    }
}

#[test]
fn async_single_step_index_range_all_and_component_work_with_fresh_and_retained_metadata() {
    for retained in [false, true] {
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let lease = Lease(Cell::new(true));
        let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
        let mut receipt = None;
        let array = root("LD/GGIO1.set");
        let profile = root("LD/GGIO1.profile");
        let selections = vec![
            DataSelection::new(array.clone()).index(1).unwrap(),
            DataSelection::new(array.clone()).range(0, 2).unwrap(),
            DataSelection::new(array.clone()).all().unwrap(),
            DataSelection::new(profile.clone())
                .component("flag")
                .unwrap(),
        ];
        let peer = RefCell::new(Peer {
            scalar_elements: true,
            expected: selections.clone(),
            ..Peer::default()
        });
        {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                async {
                    let mut edit = adapter
                        .setting_group_edit(
                            SettingGroupEditConfig::new(
                                SettingGroupReference::parse("LD/LLN0.SGCB").unwrap(),
                                2,
                                4,
                            ),
                            binding,
                            &mut receipt,
                            context(),
                        )
                        .await?;
                    let values = [
                        OwnedData::Boolean(true),
                        OwnedData::Array(vec![OwnedData::Boolean(true); 2]),
                        OwnedData::Array(vec![OwnedData::Boolean(true); 3]),
                        OwnedData::Boolean(true),
                    ];
                    if retained {
                        let mut snapshot = edit
                            .metadata_snapshot(
                                &[array, profile],
                                SettingMetadataSnapshotLimits {
                                    max_entries: 2,
                                    max_retained_bytes: 128,
                                },
                                1,
                            )
                            .await?;
                        for (selection, value) in selections.iter().zip(&values) {
                            snapshot.stage(selection, value.as_borrowed()).await?;
                            assert_eq!(snapshot.read(selection).await?, *value);
                        }
                    } else {
                        for (selection, value) in selections.iter().zip(&values) {
                            edit.stage_selected(selection, value.as_borrowed()).await?;
                            assert_eq!(edit.read_selected(selection).await?, *value);
                        }
                    }
                    assert_eq!(edit.recovery().writes_admitted, 4);
                    edit.release(context()).await?;
                    Ok(())
                },
                &mut server,
                |server, wire| peer.borrow_mut().respond(server, &wire),
            )
            .unwrap();
        }
        assert_eq!((peer.borrow().reads, peer.borrow().writes), (4, 4));
        assert_eq!(peer.borrow().metadata, if retained { 2 } else { 8 });
        assert_eq!(receipt.unwrap().phase, CallerSettingGroupPhase::Complete);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fresh/retained path/range/all wire matrix with ordered SGCB cleanup"
)]
fn async_selected_paths_validate_root_projection_and_retained_roots_avoid_metadata_requery() {
    for retained in [false, true] {
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let lease = Lease(Cell::new(true));
        let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
        let mut receipt = None;
        let array = root("LD/GGIO1.set");
        let scalar = root("LD/GGIO1.scalar");
        let selections = vec![
            DataSelection::new(array.clone())
                .index(1)
                .unwrap()
                .component("flag")
                .unwrap(),
            DataSelection::new(array.clone())
                .range(0, 2)
                .unwrap()
                .component("flag")
                .unwrap(),
            DataSelection::new(array.clone())
                .all()
                .unwrap()
                .component("flag")
                .unwrap(),
        ];
        let invalid = DataSelection::new(array.clone())
            .index(3)
            .unwrap()
            .component("flag")
            .unwrap();
        let peer = RefCell::new(Peer {
            expected: selections.clone(),
            ..Peer::default()
        });
        let result = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                async {
                    let mut edit = adapter
                        .setting_group_edit(
                            SettingGroupEditConfig::new(
                                SettingGroupReference::parse("LD/LLN0.SGCB").unwrap(),
                                2,
                                3,
                            ),
                            binding,
                            &mut receipt,
                            context(),
                        )
                        .await?;
                    if retained {
                        let mut snapshot = edit
                            .metadata_snapshot(
                                &[array.clone(), scalar.clone()],
                                SettingMetadataSnapshotLimits {
                                    max_entries: 2,
                                    max_retained_bytes: 256,
                                },
                                42,
                            )
                            .await?;
                        assert_eq!((snapshot.len(), snapshot.generation()), (2, 42));
                        assert!(!snapshot.is_empty());
                        assert!(snapshot.retained_bytes() <= 256);
                        assert!(snapshot.schema(&array).is_ok());
                        assert!(snapshot.schema(&root("LD/GGIO1.missing")).is_err());
                        assert!(snapshot.stage(&invalid, Data::Boolean(true)).await.is_err());
                        for (index, selection) in selections.iter().enumerate() {
                            let value = if index == 0 {
                                Data::Boolean(true)
                            } else {
                                Data::Array(vec![Data::Boolean(true); index + 1])
                            };
                            assert!(snapshot.stage(selection, Data::Unsigned(9)).await.is_err());
                            snapshot.stage(selection, value).await?;
                            assert!(snapshot.read(selection).await.is_ok());
                        }
                    } else {
                        assert!(
                            edit.stage_selected(&invalid, Data::Boolean(true))
                                .await
                                .is_err()
                        );
                        for (index, selection) in selections.iter().enumerate() {
                            let value = if index == 0 {
                                Data::Boolean(true)
                            } else {
                                Data::Array(vec![Data::Boolean(true); index + 1])
                            };
                            edit.stage_selected(selection, value).await?;
                            assert!(edit.read_selected(selection).await.is_ok());
                        }
                    }
                    assert_eq!(edit.recovery().writes_admitted, 3);
                    edit.confirm().await?;
                    edit.release(context()).await?;
                    Ok(())
                },
                &mut server,
                |server, wire| peer.borrow_mut().respond(server, &wire),
            )
        };
        result.unwrap();
        assert_eq!((peer.borrow().reads, peer.borrow().writes), (3, 3));
        assert_eq!(peer.borrow().metadata, if retained { 2 } else { 7 });
        assert_eq!(receipt.unwrap().phase, CallerSettingGroupPhase::Complete);
        assert_eq!(client.state(), MmsClientState::Ready);
    }
}

#[test]
fn async_metadata_capture_refuses_duplicates_and_limits_without_publishing_partial_schemas() {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let lease = Lease(Cell::new(true));
    let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
    let mut receipt = None;
    let roots = [root("LD/GGIO1.first"), root("LD/GGIO1.second")];
    let peer = RefCell::new(Peer::default());
    {
        let mut adapter = client.asynchronous(&mut wake);
        drive(
            async {
                let mut edit = adapter
                    .setting_group_edit(
                        SettingGroupEditConfig::new(
                            SettingGroupReference::parse("LD/LLN0.SGCB").unwrap(),
                            2,
                            1,
                        ),
                        binding,
                        &mut receipt,
                        context(),
                    )
                    .await?;
                let limits = SettingMetadataSnapshotLimits {
                    max_entries: 2,
                    max_retained_bytes: 4,
                };
                assert!(edit.metadata_snapshot(&[], limits, 1).await.is_err());
                assert!(
                    edit.metadata_snapshot(&[roots[0].clone(), roots[0].clone()], limits, 1)
                        .await
                        .is_err()
                );
                assert!(
                    edit.metadata_snapshot(
                        &roots,
                        SettingMetadataSnapshotLimits {
                            max_entries: 1,
                            ..limits
                        },
                        1
                    )
                    .await
                    .is_err()
                );
                assert_eq!(peer.borrow().metadata, 0);
                assert!(
                    edit.metadata_snapshot(
                        &roots,
                        SettingMetadataSnapshotLimits {
                            max_retained_bytes: 3,
                            ..limits
                        },
                        1
                    )
                    .await
                    .is_err()
                );
                assert_eq!(peer.borrow().metadata, 2);
                assert_eq!(edit.recovery().phase, CallerSettingGroupPhase::Editing);
                {
                    let snapshot = edit.metadata_snapshot(&roots, limits, 2).await?;
                    assert_eq!(snapshot.retained_bytes(), 4);
                }
                edit.release(context()).await?;
                Ok(())
            },
            &mut server,
            |server, wire| peer.borrow_mut().respond(server, &wire),
        )
        .unwrap();
    }
    assert_eq!(peer.borrow().writes, 0);
    assert_eq!(receipt.unwrap().phase, CallerSettingGroupPhase::Complete);
}

#[test]
fn async_retained_schema_is_hidden_after_lease_loss_and_bad_selected_read_fails_session() {
    for lease_loss in [false, true] {
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let lease = Lease(Cell::new(true));
        let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
        let mut receipt = None;
        let array = root("LD/GGIO1.set");
        let selected = DataSelection::new(array.clone())
            .index(1)
            .unwrap()
            .component("flag")
            .unwrap();
        let peer = RefCell::new(Peer {
            malformed: true,
            expected: vec![selected.clone()],
            ..Peer::default()
        });
        {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                async {
                    let mut edit = adapter
                        .setting_group_edit(
                            SettingGroupEditConfig::new(
                                SettingGroupReference::parse("LD/LLN0.SGCB").unwrap(),
                                2,
                                1,
                            ),
                            binding,
                            &mut receipt,
                            context(),
                        )
                        .await?;
                    {
                        let mut snapshot = edit
                            .metadata_snapshot(
                                core::slice::from_ref(&array),
                                SettingMetadataSnapshotLimits {
                                    max_entries: 1,
                                    max_retained_bytes: 128,
                                },
                                3,
                            )
                            .await?;
                        if lease_loss {
                            lease.0.set(false);
                            assert!(snapshot.schema(&array).is_err());
                            lease.0.set(true);
                            assert!(snapshot.schema(&array).is_err());
                            assert!(
                                snapshot
                                    .stage(&selected, Data::Boolean(true))
                                    .await
                                    .is_err()
                            );
                        } else {
                            assert!(snapshot.read(&selected).await.is_err());
                            assert!(snapshot.schema(&array).is_err());
                        }
                    }
                    assert_eq!(edit.recovery().phase, CallerSettingGroupPhase::Failed);
                    Ok(())
                },
                &mut server,
                |server, wire| peer.borrow_mut().respond(server, &wire),
            )
            .unwrap();
        }
        assert_eq!(peer.borrow().writes, 0);
        assert_eq!(peer.borrow().reads, usize::from(!lease_loss));
        assert!(receipt.unwrap().selection_possible);
        assert_eq!(client.state(), MmsClientState::Disconnected);
    }
}

#[test]
fn async_partial_metadata_capture_drop_retires_original_request_and_preserves_selection_recovery() {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let lease = Lease(Cell::new(true));
    let binding = CallerSettingEngineeringBinding::new(&lease, lease.evidence().unwrap());
    let mut receipt = None;
    let mut peer = Peer::default();
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut edit = drive(
            adapter.setting_group_edit(
                SettingGroupEditConfig::new(
                    SettingGroupReference::parse("LD/LLN0.SGCB").unwrap(),
                    2,
                    1,
                ),
                binding,
                &mut receipt,
                context(),
            ),
            &mut server,
            |server, wire| peer.respond(server, &wire),
        )
        .unwrap();
        let roots = [root("LD/GGIO1.first"), root("LD/GGIO1.second")];
        let mut capture = Box::pin(edit.metadata_snapshot(
            &roots,
            SettingMetadataSnapshotLimits {
                max_entries: 2,
                max_retained_bytes: 4,
            },
            9,
        ));
        let mut outstanding = None;
        for _ in 0..10000 {
            assert!(matches!(
                capture
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Pending
            ));
            if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
                let (id, _) =
                    type_description::decode_request(&wire, TypeLimits::default()).unwrap();
                if peer.metadata == 1 {
                    outstanding = Some(id);
                    break;
                }
                peer.respond(&mut server, &wire);
            }
        }
        assert!(outstanding.is_some());
        drop(capture);
        let state = edit.recovery();
        assert_eq!(state.phase, CallerSettingGroupPhase::Failed);
        assert_eq!(state.pending, None);
        assert!(state.selection_possible);
        assert_eq!(state.writes_admitted, 0);
    }
    assert_eq!(peer.metadata, 1);
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert!(receipt.unwrap().selection_possible);
    assert!(wake.disarms > 0);
}
