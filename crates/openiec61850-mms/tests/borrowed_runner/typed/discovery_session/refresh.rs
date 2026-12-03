//! Same scoped client and arenas, with complete publication per observation.
use super::*;

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "all three original scopes retain quotas and invocation fences while changing schema and cancelling refreshed plans"
)]
fn scoped_refresh_revalidates_names_schemas_and_pending_ownership() {
    for scope in [
        ObjectScope::VmdSpecific,
        ObjectScope::DomainSpecific(b"LD0"),
        ObjectScope::AssociationSpecific,
    ] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [CallerNameListSlot::EMPTY; 2];
        let mut bytes = [0x55; 8];
        let mut schema_bytes = [[0x66; 128]; 2];
        let mut schemas = schema_bytes
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let mut plan = CallerMmsDiscoveryPlan::new(
            names(scope, &mut slots, &mut bytes),
            &mut schemas,
            limits(),
        )
        .unwrap();
        let mut operations = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(1),
        )
        .unwrap();
        assert!(plan.restart(1, 100).is_err());
        for generation in 1..=2 {
            assert_eq!(plan.generation(), generation);
            assert!(plan.variable(0).is_err());
            let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
            let id = session.queue_next_fresh::<Infallible>(1).unwrap();
            let mut wire = drain_acse(session.acse_mut(), 1);
            let BorrowedMmsEvent::Data(request) = super::super::super::event(&mut right, &mut wire)
            else {
                panic!("original request")
            };
            let query = decode_get_name_list_request(request).unwrap().1;
            assert_eq!(query.object_scope, scope);
            assert_eq!(query.continue_after, None);
            // Reuse an old identifier with changed metadata; no schema cache is permitted.
            name_reply(&mut session, &mut right, id, &[b"v"], false);
            session.accept_response::<Infallible>(1).unwrap();
            let id = session.queue_next_fresh::<Infallible>(1).unwrap();
            drop(drain_acse(session.acse_mut(), 1));
            let expected = if generation == 1 {
                BorrowedTypeDescription::Boolean
            } else {
                BorrowedTypeDescription::Unsigned(16)
            };
            schema_reply(&mut session, &mut right, id, &expected);
            session.accept_response::<Infallible>(1).unwrap();
            assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
            drop(session);
            assert_eq!(
                plan.variable(0).unwrap().attributes.description.node(),
                expected
            );
            let before = plan.usage();
            assert!(plan.restart(60, 60).is_err());
            assert_eq!(plan.usage(), before);
            assert_eq!(plan.generation(), generation);
            assert_eq!(
                plan.variable(0).unwrap().attributes.description.node(),
                expected
            );
            plan.restart(1, 60).unwrap();
            assert_eq!(plan.usage(), CallerMmsDiscoveryUsage::default());
        }
        let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
        let pending = session.queue_next_fresh::<Infallible>(1).unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        drop(session);
        assert_eq!(plan.state(), CallerMmsDiscoveryState::Cancelled);
        plan.restart(1, 70).unwrap();
        assert!(client.bind_discovery_plan(&mut plan, 1).is_err());
        client.cancel::<Infallible>(pending).unwrap();
        let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
        let fresh = session.queue_next_fresh::<Infallible>(1).unwrap();
        assert!(fresh > pending);
        drop(drain_acse(session.acse_mut(), 1));
        session.cancel::<Infallible>().unwrap();
    }
}
