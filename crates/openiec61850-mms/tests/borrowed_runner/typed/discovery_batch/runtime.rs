//! End-to-end caller-owned discovery against the protected model/list service runtime.
use super::*;
use openiec61850_mms::server::*;
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one real caller-buffer handshake drives the protected runtime and client plan through all directory and schema requests"
)]
fn configured_domains_use_one_protected_runtime_and_publish_only_the_whole_batch() {
    for (automatic, deny_metadata, reject) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        struct Policy {
            deny_metadata: bool,
        }
        impl CallerMmsAccessPolicy for Policy {}
        impl CallerNamedListManagementPolicy for Policy {}
        impl CallerNamedListDirectoryPolicy for Policy {}
        impl CallerMmsModelDirectoryPolicy for Policy {
            fn authorize_model_directory(&mut self, r: CallerMmsModelDirectoryRequest<'_>) -> bool {
                assert_eq!(r.association, 7);
                true
            }
            fn authorize_model_directory_candidate(
                &mut self,
                _: CallerMmsModelDirectoryCandidate<'_>,
            ) -> bool {
                true
            }
            fn authorize_variable_attributes(
                &mut self,
                r: CallerMmsVariableAttributesAccess<'_>,
            ) -> bool {
                assert_eq!(r.request.association, 7);
                !(self.deny_metadata && r.model_index == 1)
            }
        }
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let integer = BorrowedTypeDescription::Integer(16);
        let boolean = BorrowedTypeDescription::Boolean;
        let mut values = [[0x85, 1, 1, 0x55], [0x83, 1, 0xff, 0x55]];
        let [first, second] = &mut values;
        let mut rows = [
            CallerMmsVariable::new(
                ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"z",
                },
                CallerMmsValue::attach(
                    first,
                    3,
                    Some(BorrowedType::from_node(&integer)),
                    DataLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap(),
                true,
            ),
            CallerMmsVariable::new(
                ObjectName::DomainSpecific {
                    domain_id: b"LD1",
                    item_id: b"a",
                },
                CallerMmsValue::attach(
                    second,
                    3,
                    Some(BorrowedType::from_node(&boolean)),
                    DataLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap(),
                false,
            ),
        ];
        let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        let mut list_slots = [];
        let mut lists =
            CallerNamedListRegistry::attach(&mut list_slots, CallerNamedListLimits::default())
                .unwrap();
        let mut policy = Policy { deny_metadata };
        let mut services = CallerMmsLocalDataServices::new(
            &mut model,
            &mut lists,
            7,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut [],
                write_results: &mut [],
            },
            CallerMmsDataServiceLimits {
                read: CallerMmsReadLimits {
                    max_response_bytes: 128,
                    ..CallerMmsReadLimits::default()
                },
                ..CallerMmsDataServiceLimits::default()
            },
        )
        .unwrap();
        let mut directory_indices = [usize::MAX; 2];
        let mut runtime = services.with_discovery(
            &mut directory_indices,
            CallerMmsDirectoryLimits {
                page: NameListLimits {
                    max_identifiers: 1,
                    ..NameListLimits::default()
                },
                max_response_bytes: 32,
                ..CallerMmsDirectoryLimits::default()
            },
        );
        let mapped = core::cell::Cell::new(0);
        let classes = [ErrorClass { class: 7, value: 3 }];
        let reason = openiec61850_mms::error_pdu::RejectReason {
            pdu_type: 1,
            value: 4,
        };
        let replies = [if reject {
            CallerMmsNegativeReply::Reject(reason)
        } else {
            CallerMmsNegativeReply::Confirmed(classes[0])
        }];
        let mut error_policy =
            |request: BorrowedServerRequest<'_>, error: &CallerMmsDirectoryDataServiceError| {
                assert!(matches!(
                    request.value,
                    BorrowedMmsRequest::GetVariableAccessAttributes { .. }
                ));
                if matches!(
                    error,
                    CallerMmsDirectoryDataServiceError::VariableAttributes(
                        CallerMmsVariableAttributesError::AccessDenied
                    )
                ) {
                    mapped.set(mapped.get() + 1);
                    Some(0)
                } else {
                    None
                }
            };
        let mut responder = runtime
            .with_negative_replies(&mut error_policy, &replies)
            .unwrap();
        let mut adapter = responder.adapter();
        let mut name_slots = [[CallerNameListSlot::EMPTY; 2]; 2];
        let mut name_bytes = [[0x55; 8]; 2];
        let mut schema_bytes = [[[0x55; 128]; 2]; 2];
        let [bytes0, bytes1] = &mut schema_bytes;
        let mut schemas0 = bytes0
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let mut schemas1 = bytes1
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let [slots0, slots1] = &mut name_slots;
        let [names0, names1] = &mut name_bytes;
        let mut domain_bytes = [[0x77; 8]; 2];
        let [domain0, domain1] = &mut domain_bytes;
        let scan0 = names(
            if automatic {
                ObjectScope::VmdSpecific
            } else {
                ObjectScope::DomainSpecific(b"LD0")
            },
            slots0,
            names0,
        );
        let scan1 = names(
            if automatic {
                ObjectScope::VmdSpecific
            } else {
                ObjectScope::DomainSpecific(b"LD1")
            },
            slots1,
            names1,
        );
        let mut plans = [
            if automatic {
                CallerMmsDiscoveryPlan::new_domain(scan0, &mut schemas0, domain0, limits())
            } else {
                CallerMmsDiscoveryPlan::new(scan0, &mut schemas0, limits())
            }
            .unwrap(),
            if automatic {
                CallerMmsDiscoveryPlan::new_domain(scan1, &mut schemas1, domain1, limits())
            } else {
                CallerMmsDiscoveryPlan::new(scan1, &mut schemas1, limits())
            }
            .unwrap(),
        ];
        let mut catalog_slots = [CallerNameListSlot::EMPTY; 2];
        let mut catalog_bytes = [0x88; 16];
        let catalog = CallerNameListScan::new(
            ObjectClass::Domain,
            ObjectScope::VmdSpecific,
            CallerNameListScanLimits {
                max_identifiers: 2,
                max_name_bytes: 16,
                page: NameListLimits {
                    max_identifiers: 1,
                    max_identifier_length: 8,
                },
                ..CallerNameListScanLimits::default()
            },
            50,
            &mut catalog_slots,
            &mut catalog_bytes,
        )
        .unwrap();
        let mut batch = if automatic {
            CallerMmsDiscoveryBatch::discover_domains(
                catalog,
                &mut plans,
                CallerMmsDiscoveryBatchLimits::default(),
            )
        } else {
            CallerMmsDiscoveryBatch::new(&mut plans, 50, CallerMmsDiscoveryBatchLimits::default())
        }
        .unwrap();
        assert_eq!(batch.scope_count(), if automatic { 0 } else { 2 });
        {
            let mut operations = [MmsOperationSlot::EMPTY; 1];
            let mut client = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(1),
            )
            .unwrap();
            let mut session = client.bind_discovery_batch(&mut batch, 1).unwrap();
            for expected in 1..=if automatic { 6 } else { 4 } {
                assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), expected);
                let mut wire = drain_acse(session.acse_mut(), 1);
                let BorrowedMmsEvent::Data(request) =
                    super::super::super::event(&mut right, &mut wire)
                else {
                    panic!("discovery request")
                };
                if automatic && expected <= 2 {
                    let (_, query) = decode_get_name_list_request(request).unwrap();
                    assert_eq!(query.object_class, ObjectClass::Domain);
                    assert_eq!(query.object_scope, ObjectScope::VmdSpecific);
                    assert_eq!(
                        query.continue_after,
                        if expected == 1 {
                            None
                        } else {
                            Some(b"LD0".as_slice())
                        }
                    );
                    assert!(session.discovering_domains());
                    assert_eq!(session.scope_index(), None);
                }
                if deny_metadata && expected == 6 {
                    while right
                        .acse_mut()
                        .queue_data::<Infallible>(&[0xa3, 0])
                        .is_ok()
                    {}
                    assert!(
                        right
                            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
                            .is_err()
                    );
                    assert_eq!(mapped.get(), 1);
                    // Redispatch must not run the application or mapper again while a reply is saved.
                    assert!(
                        right
                            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
                            .is_err()
                    );
                    assert_eq!(mapped.get(), 1);
                    drop(drain(&mut right, 1));
                    right.retry_prepared_response::<Infallible>().unwrap();
                    assert_eq!(mapped.get(), 1);
                } else {
                    right
                        .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
                        .unwrap();
                }
                assert!(matches!(
                    event(&mut session, &mut drain(&mut right, 1)),
                    BorrowedMmsEvent::Data(_)
                ));
                let accepted = session.accept_response::<Infallible>(1).unwrap();
                assert_eq!(accepted.scope_index.is_none(), automatic && expected <= 2);
                if deny_metadata && expected == 6 {
                    if reject {
                        let Some(BorrowedMmsNegative::Rejected(error)) = accepted.negative else {
                            panic!("correlated metadata Reject")
                        };
                        assert_eq!(error.original_invoke_id, Some(6));
                        assert_eq!(error.reason, reason);
                    } else {
                        let Some(BorrowedMmsNegative::Service(error)) = accepted.negative else {
                            panic!("correlated metadata denial")
                        };
                        assert_eq!(error.invoke_id, 6);
                        assert_eq!(error.service_error.error_class, classes[0]);
                    }
                    assert_eq!(accepted.state, CallerMmsDiscoveryState::Cancelled);
                    assert_eq!(session.pending_count(), 0);
                    assert_eq!(session.usage(), CallerMmsDiscoveryBatchUsage::default());
                }
            }
            if deny_metadata {
                assert_eq!(session.state(), CallerMmsDiscoveryState::Cancelled);
                assert_eq!(mapped.get(), 1);
            } else {
                assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
                assert_eq!(
                    session.usage().discovery.names.pages,
                    if automatic { 4 } else { 2 }
                );
                assert_eq!(
                    session.usage().discovery.names.identifiers,
                    if automatic { 4 } else { 2 }
                );
                assert_eq!(
                    session.usage().discovery.names.name_bytes,
                    if automatic { 14 } else { 2 }
                );
                assert_eq!(session.usage().discovery.attributes, 2);
                assert_eq!(session.usage().completed_scopes, 2);
                let mut expired = [];
                assert_eq!(
                    session.expire_into::<Infallible>(50, &mut expired).unwrap(),
                    0
                );
                assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
            }
            drop(session);
        }
        if deny_metadata {
            assert!(batch.variable(0, 0).is_err());
            assert!(batch.variable(1, 0).is_err());
            assert_eq!(batch.state(), CallerMmsDiscoveryState::Cancelled);
            continue;
        }
        assert_eq!(batch.scope(0), Some(ObjectScope::DomainSpecific(b"LD0")));
        assert_eq!(batch.scope(1), Some(ObjectScope::DomainSpecific(b"LD1")));
        assert!(!batch.discovering_domains());
        assert_eq!(batch.variable_count(0), Some(1));
        assert_eq!(batch.variable_count(1), Some(1));
        assert_eq!(
            batch.variable(1, 0).unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD1",
                item_id: b"a"
            }
        );
        assert_eq!(
            batch.variable(1, 0).unwrap().attributes.description.node(),
            boolean
        );
        assert_eq!(
            batch.variable(0, 0).unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"z"
            }
        );
        assert_eq!(
            batch.variable(0, 0).unwrap().attributes.description.node(),
            integer
        );
    }
}
