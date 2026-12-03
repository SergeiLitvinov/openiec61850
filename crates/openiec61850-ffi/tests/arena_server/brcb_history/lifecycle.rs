//! A late original-clock or region failure must not disconnect an earlier native pair.
use super::*;
#[test]
fn native_history_group_disconnect_preflights_every_owner_before_atomic_retirement() {
    let mut profile = rcb_config();
    profile.class_ = 2;
    profile.sequence = 0;
    profile.options = [0x7b, 0x80];
    let mut connections = [arena(), arena()];
    let servers = connections
        .each_mut()
        .map(|(m, n)| (m.as_mut_ptr().cast::<c_void>(), *n));
    let mut rcbs = [rcb(profile), rcb(profile)];
    let regions = rcbs
        .each_mut()
        .map(|(m, n)| (m.as_mut_ptr().cast::<c_void>(), *n));
    let retained = [memory(3), memory(3)];
    let histories = retained.each_ref().map(|(_, h)| *h);
    let mut lower = vec![Storage::new(), Storage::new()].into_boxed_slice();
    let mut upper = [Upper::new(), Upper::new()];
    let mut peers = lower
        .iter_mut()
        .zip(upper.iter_mut())
        .map(|(l, u)| client(l, u, true))
        .collect::<Vec<_>>();
    let mut drivers = [driver(), driver()];
    let names = [
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$r1$ResvTms",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$r1$RptEna",
        },
    ];
    let (request, size) = write(
        &names,
        &[BorrowedData::Integer(60), BorrowedData::Boolean(true)],
        7,
    );
    let targets = [0, 1].map(|i| OpenIec61850ArenaBrcbLifecycleTarget {
        rcb: regions[i].0,
        rcb_length: regions[i].1,
        history: histories[i],
    });
    for i in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(histories[i], config(3)) }),
            0
        );
        connect_server(
            servers[i].0,
            servers[i].1,
            &mut drivers[i],
            &mut peers[i],
            true,
        );
        let response = exchange_history(
            servers[i].0,
            servers[i].1,
            regions[i].0,
            regions[i].1,
            histories[i],
            &mut drivers[i],
            &mut peers[i],
            &request[..size],
            OWNER,
            b"original",
        );
        assert!(decode_write_response_borrowed(&response).is_ok());
        capture(histories[i], 1);
    }
    let check_active = || {
        for i in 0..2 {
            assert_eq!(info(regions[i].0, regions[i].1).enabled, 1);
            assert_eq!(inspect(histories[i]).enabled, 1);
            assert_eq!(inspect(histories[i]).records, 1);
            assert_eq!(inspect(histories[i]).next_entry_id[7], 12);
        }
    };
    let disconnect = |items: &[OpenIec61850ArenaBrcbLifecycleTarget], at| {
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_history_group_disconnect(
                items.as_ptr(),
                items.len(),
                span(b"original"),
                OWNER,
                at,
            )
        })
    };
    assert_eq!(disconnect(&[targets[0], targets[0]], 1), 1);
    check_active();
    let wrong_length = [
        targets[0],
        OpenIec61850ArenaBrcbLifecycleTarget {
            rcb_length: regions[1].1 - 1,
            ..targets[1]
        },
    ];
    assert_eq!(disconnect(&wrong_length, 1), 6);
    check_active();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_history_group_disconnect(
                targets.as_ptr(),
                2,
                OpenIec61850Bytes {
                    data: regions[1].0.cast(),
                    length: 1,
                },
                OWNER,
                1,
            )
        }),
        1
    );
    check_active();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_history_group_disconnect(
                core::ptr::null(),
                0,
                span(b"original"),
                OWNER,
                0,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_expire(histories[1], 5) }),
        0
    );
    assert_eq!(disconnect(&targets, 1), 6);
    check_active();
    assert_eq!(disconnect(&targets, 5), 0);
    for i in 0..2 {
        assert_eq!(info(regions[i].0, regions[i].1).enabled, 0);
        assert_eq!(info(regions[i].0, regions[i].1).owner_present, 0);
        assert_eq!(inspect(histories[i]).enabled, 0);
        assert_eq!(inspect(histories[i]).records, 1);
        assert_eq!(inspect(histories[i]).next_entry_id[7], 12);
    }
    assert_eq!(disconnect(&targets, 0), 0); // already retired: stale callbacks do not observe time
    for i in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(histories[i]) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_deinit(regions[i].0, regions[i].1)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(servers[i].0, servers[i].1) }),
            0
        );
    }
}
