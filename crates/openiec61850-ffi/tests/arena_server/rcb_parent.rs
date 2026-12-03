//! Native Read permission includes the whole original RCB, retaining attribute checks.
use super::*;
#[test]
fn native_parent_rcb_read_obeys_read_bit_for_urcb_and_retained_brcb() {
    for class in [1, 2] {
        let (mut connection, sl) = arena();
        let server = connection.as_mut_ptr().cast();
        let mut config = rcb_config();
        config.class_ = class;
        config.sequence = 0;
        let (mut memory, length) = rcb(config);
        let rcb = memory.as_mut_ptr().cast();
        let (mut retained, history) = brcb_history_api::memory(2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_brcb_history_init(history, brcb_history_api::config(2))
            }),
            0
        );
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        let names = [ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: if class == 1 {
                b"LLN0$RP$r1"
            } else {
                b"LLN0$BR$r1"
            },
        }];
        let mut encoded = [0; 256];
        let count = encode_read_request_into(
            7,
            BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            },
            &mut encoded,
        )
        .unwrap();
        for permissions in [0, 2, 1] {
            peer.queue_data::<Infallible>(&encoded[..count]).unwrap();
            driver.backend.rx = drain(&mut peer, 1);
            until(server, sl, &mut driver, 2);
            let calls = driver.backend.calls;
            let status = no_alloc(|| unsafe {
                if class == 1 {
                    openiec61850_arena_server_dispatch_rcb(
                        server,
                        sl,
                        1,
                        rcb,
                        length,
                        policy(permissions),
                    )
                } else {
                    openiec61850_arena_server_dispatch_rcb_history(
                        server,
                        sl,
                        1,
                        rcb,
                        length,
                        history,
                        span(b"original"),
                        policy(permissions),
                    )
                }
            });
            assert_eq!(status, 0);
            assert_eq!(calls, driver.backend.calls);
            let mut wire = drain_server(server, sl, &mut driver);
            let BorrowedMmsEvent::Data(reply) = super::super::super::event(&mut peer, &mut wire)
            else {
                panic!()
            };
            if permissions == 1 {
                let (id, read) = decode_read_response_with_specification_borrowed(
                    reply,
                    VariableAccessLimits::default(),
                )
                .unwrap();
                assert_eq!(id, 7);
                let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
                    read.results.iter().next()
                else {
                    panic!()
                };
                assert!(fields.len() >= 8);
                assert_eq!(
                    fields.iter().next().unwrap(),
                    BorrowedData::VisibleString(b"report")
                );
            } else {
                assert_eq!(decode_confirmed_error(reply).unwrap().invoke_id, 7);
            }
            assert_eq!(info(rcb, length).owner_present, 0);
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(rcb, length) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(history) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
            0
        );
        retained.fill(0xa5);
    }
}
