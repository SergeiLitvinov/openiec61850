//! Reuse the original association and arenas across changing complete observations.
use super::*;

fn queued<'a>(
    session: &mut CallerMmsDiscoveryBatchSession<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    right: &'a mut BorrowedMmsRunner<'_, '_>,
) -> (u32, &'a [u8]) {
    let id = session.queue_next_fresh::<Infallible>(1).unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    let BorrowedMmsEvent::Data(request) = super::super::super::event(right, &mut wire) else {
        panic!("original request")
    };
    (id, request)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one association refreshes the same arenas across changed domains, schemas, empty catalogs and cancellation"
)]
fn refresh_replaces_whole_catalog_and_schemas_without_rewinding_invoke_ids() {
    for automatic in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut name_slots = [[CallerNameListSlot::EMPTY; 2]; 2];
        let mut name_bytes = [[0x55; 8]; 2];
        let mut schema_bytes = [[[0x66; 128]; 2]; 2];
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
        let mut plans = [
            if automatic {
                CallerMmsDiscoveryPlan::new_domain(
                    names(ObjectScope::VmdSpecific, slots0, names0),
                    &mut schemas0,
                    domain0,
                    limits(),
                )
            } else {
                CallerMmsDiscoveryPlan::new(
                    names(ObjectScope::DomainSpecific(b"LD0"), slots0, names0),
                    &mut schemas0,
                    limits(),
                )
            }
            .unwrap(),
            if automatic {
                CallerMmsDiscoveryPlan::new_domain(
                    names(ObjectScope::VmdSpecific, slots1, names1),
                    &mut schemas1,
                    domain1,
                    limits(),
                )
            } else {
                CallerMmsDiscoveryPlan::new(
                    names(ObjectScope::DomainSpecific(b"LD1"), slots1, names1),
                    &mut schemas1,
                    limits(),
                )
            }
            .unwrap(),
        ];
        let mut catalog_slots = [CallerNameListSlot::EMPTY; 2];
        let mut catalog_bytes = [0x88; 16];
        let mut batch = if automatic {
            CallerMmsDiscoveryBatch::discover_domains(
                CallerNameListScan::new(
                    ObjectClass::Domain,
                    ObjectScope::VmdSpecific,
                    CallerNameListScanLimits {
                        max_identifiers: 2,
                        max_name_bytes: 16,
                        page: NameListLimits {
                            max_identifiers: 2,
                            max_identifier_length: 8,
                        },
                        ..CallerNameListScanLimits::default()
                    },
                    50,
                    &mut catalog_slots,
                    &mut catalog_bytes,
                )
                .unwrap(),
                &mut plans,
                CallerMmsDiscoveryBatchLimits::default(),
            )
        } else {
            CallerMmsDiscoveryBatch::new(&mut plans, 50, CallerMmsDiscoveryBatchLimits::default())
        }
        .unwrap();
        let mut operations = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(1),
        )
        .unwrap();
        let mut last_id = 0;
        assert!(batch.restart(1, 100).is_err()); // Fresh/active observation cannot be superseded.
        for generation in 1..=3 {
            assert_eq!(batch.generation(), generation);
            if generation > 1 {
                assert!(batch.variable(0, 0).is_err());
                assert_eq!(batch.usage(), CallerMmsDiscoveryBatchUsage::default());
                if automatic {
                    assert_eq!(batch.scope_count(), 0);
                    assert_eq!(batch.scope(0), None);
                }
            }
            let mut session = client.bind_discovery_batch(&mut batch, 1).unwrap();
            if automatic {
                let (id, request) = queued(&mut session, &mut right);
                assert!(id > last_id);
                last_id = id;
                let query = decode_get_name_list_request(request).unwrap().1;
                assert_eq!(query.object_class, ObjectClass::Domain);
                assert_eq!(query.continue_after, None);
                let identities: &[&[u8]] = match generation {
                    1 => &[b"LD0", b"LD1"],
                    2 => &[b"LD1"],
                    _ => &[],
                };
                name_reply(&mut session, &mut right, id, identities, false);
                session.accept_response::<Infallible>(1).unwrap();
            }
            let count = if automatic {
                match generation {
                    1 => 2,
                    2 => 1,
                    _ => 0,
                }
            } else {
                2
            };
            for index in 0..count {
                let (id, request) = queued(&mut session, &mut right);
                assert!(id > last_id);
                last_id = id;
                let query = decode_get_name_list_request(request).unwrap().1;
                assert_eq!(query.continue_after, None);
                let domain: &[u8] = if automatic && generation == 2 || index == 1 {
                    b"LD1"
                } else {
                    b"LD0"
                };
                assert_eq!(query.object_scope, ObjectScope::DomainSpecific(domain));
                let names: &[&[u8]] = match generation {
                    1 => &[b"z"],
                    2 => &[b"a"],
                    _ => &[],
                };
                name_reply(&mut session, &mut right, id, names, false);
                session.accept_response::<Infallible>(1).unwrap();
                if generation < 3 {
                    let (id, request) = queued(&mut session, &mut right);
                    assert!(id > last_id);
                    last_id = id;
                    let (_, name) = decode_request(request, TypeLimits::default()).unwrap();
                    assert_eq!(
                        name,
                        ObjectName::DomainSpecific {
                            domain_id: domain,
                            item_id: if generation == 1 { b"z" } else { b"a" }
                        }
                    );
                    schema_reply(
                        &mut session,
                        &mut right,
                        id,
                        &if generation == 1 {
                            BorrowedTypeDescription::Boolean
                        } else {
                            BorrowedTypeDescription::Integer(32)
                        },
                    );
                    session.accept_response::<Infallible>(1).unwrap();
                }
            }
            assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
            drop(session);
            assert_eq!(batch.scope_count(), count);
            if generation < 3 {
                let observed = batch.variable(0, 0).unwrap();
                assert_eq!(
                    observed.name,
                    ObjectName::DomainSpecific {
                        domain_id: if automatic && generation == 2 {
                            b"LD1"
                        } else {
                            b"LD0"
                        },
                        item_id: if generation == 1 { b"z" } else { b"a" },
                    }
                );
                let expected = if generation == 1 {
                    BorrowedTypeDescription::Boolean
                } else {
                    BorrowedTypeDescription::Integer(32)
                };
                assert_eq!(observed.attributes.description.node(), expected);
            } else {
                assert!(batch.variable(0, 0).is_err());
            }
            let before = batch.usage();
            assert!(batch.restart(100, 100).is_err());
            assert_eq!(batch.state(), CallerMmsDiscoveryState::Complete);
            assert_eq!(batch.generation(), generation);
            assert_eq!(batch.usage(), before);
            batch.restart(1, 50 + generation).unwrap();
        }
        // Dropping a pending scan leaves its ID owned by the client. Refresh cannot bypass it.
        let mut session = client.bind_discovery_batch(&mut batch, 1).unwrap();
        let (pending, _) = queued(&mut session, &mut right);
        drop(session);
        assert_eq!(batch.state(), CallerMmsDiscoveryState::Cancelled);
        batch.restart(1, 100).unwrap();
        assert!(client.bind_discovery_batch(&mut batch, 1).is_err());
        client.cancel::<Infallible>(pending).unwrap();
        let mut session = client.bind_discovery_batch(&mut batch, 1).unwrap();
        let (fresh, _) = queued(&mut session, &mut right);
        assert!(fresh > pending);
        // A late previous-generation response cannot advance the new observation.
        name_reply(&mut session, &mut right, pending, &[b"stale"], false);
        let before = session.usage();
        assert!(session.accept_response::<Infallible>(1).is_err());
        assert_eq!(session.pending_id(), Some(fresh));
        assert_eq!(session.usage(), before);
        session.discard_pending_pdu();
        session.cancel::<Infallible>().unwrap();
    }
}
