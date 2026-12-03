//! Disabled rebinding preserves both original histories and refuses before lease on invalid input.
use super::*;
#[test]
fn lcb_rebind_validates_clock_schema_and_lease_before_replacing_disabled_engineering() {
    for allowed in [false, true] {
        fixture(true, |model| {
            let mut bytes = [[[0; 256]; 1]; 2];
            let mut slots = bytes
                .each_mut()
                .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
            let mut journals = slots
                .iter_mut()
                .zip([b"old".as_slice(), b"new"])
                .map(|(slots, item_id)| {
                    CallerJournalStore::attach(
                        ObjectName::DomainSpecific {
                            domain_id: b"LD",
                            item_id,
                        },
                        slots,
                        CallerJournalStoreLimits::default(),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            for (index, journal) in journals.iter_mut().enumerate() {
                changes::with_write(model, [10, 20], |prepared| {
                    prepared.commit_logged(
                        journal,
                        CallerMmsJournalRecord {
                            entry_id: if index == 0 { b"old" } else { b"new" },
                            time: if index == 0 {
                                &[0, 0, 0, 1]
                            } else {
                                &[0, 0, 0, 1, 0, 1]
                            },
                            ..changes::record()
                        },
                    )
                })
                .unwrap();
            }
            let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x48).unwrap());
            control.configure_period(1, Some(9)).unwrap();
            control.configure(1, true, control.triggers()).unwrap();
            let calls = Cell::new(0);
            let mut policy = Policy {
                calls: &calls,
                deny: None,
                configuration: allowed,
                deny_leaf: None,
                selections: true,
            };
            let mut attributes = [A::Enabled; 2];
            let mut commands = [CallerMmsLogCommand::Enable(false); 2];
            let mut results = [WriteResult::Success; 2];
            let old = CallerMmsLcbBinding {
                log_reference: "LD/old",
                ..binding()
            };
            let replacement = CallerMmsLcbBinding {
                name: "replacement",
                data_set: "LD/alternate",
                log_reference: "LD/new",
                ..binding()
            };
            let profile = CallerMmsLcbMetadata {
                maximum_entry_id: 8,
                includes_date: true,
            };
            let mut service = CallerMmsLcbService::new(
                &mut control,
                &journals[0],
                old,
                CallerMmsLcbServiceContext {
                    association: CallerMmsReportAssociation {
                        id: 1,
                        generation: 1,
                    },
                    now: 1,
                },
                CallerMmsLcbServiceWorkspace {
                    attributes: &mut attributes,
                    commands: &mut commands,
                    results: &mut results,
                },
                &mut policy,
                ServerServiceLimits::default(),
            )
            .unwrap();
            assert!(
                service
                    .rebind(replacement, &journals[1], 4, Some(profile))
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(service.control().integrity_at(), Some(10));
            let mut item = [0; 64];
            let name = old.attribute_into(A::Enabled, 64, &mut item).unwrap();
            service
                .handle_service(
                    write(&[name], &[BorrowedData::Boolean(false)]),
                    &mut [0; 128],
                )
                .unwrap();
            service.set_context(CallerMmsLcbServiceContext {
                association: CallerMmsReportAssociation {
                    id: 2,
                    generation: 3,
                },
                now: 0,
            });
            let before = calls.get();
            assert!(
                service
                    .rebind(replacement, &journals[1], 4, Some(profile))
                    .is_err()
            );
            assert_eq!(calls.get(), before);
            service.set_context(CallerMmsLcbServiceContext {
                association: CallerMmsReportAssociation {
                    id: 2,
                    generation: 3,
                },
                now: 2,
            });
            assert!(
                service
                    .rebind(
                        replacement,
                        &journals[1],
                        4,
                        Some(CallerMmsLcbMetadata {
                            includes_date: false,
                            ..profile
                        })
                    )
                    .is_err()
            );
            assert_eq!(calls.get(), before);
            assert_eq!(
                service
                    .rebind(replacement, &journals[1], 4, Some(profile))
                    .is_ok(),
                allowed
            );
            assert_eq!(service.control().members(), if allowed { 4 } else { 2 });
            assert_eq!(
                service.control().last_now(),
                Some(if allowed { 2 } else { 1 })
            );
            assert_eq!(service.control().integrity_period(), Some(9));
            assert_eq!(service.control().integrity_at(), None);
            assert_eq!(journals[0].len(), 1);
            assert_eq!(journals[1].len(), 1);
            if allowed {
                let mut bytes = [0; 64];
                let name = replacement
                    .attribute_into(A::OldTime, 64, &mut bytes)
                    .unwrap();
                let names = [name];
                let request = BorrowedServerRequest {
                    invoke_id: 1,
                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                        specification_with_result: false,
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&names),
                        ),
                    }),
                };
                let mut output = [0; 256];
                let n = service.handle_service(request, &mut output).unwrap();
                assert_eq!(
                    decode_read_response_borrowed(&output[..n])
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(BorrowedAccessResult::Success(BorrowedData::BinaryTime(&[
                        0, 0, 0, 1, 0, 1
                    ])))
                );
            }
        });
    }
}
