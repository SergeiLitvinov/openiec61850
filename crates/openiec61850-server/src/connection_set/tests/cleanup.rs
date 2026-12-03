//! Owner cleanup regressions; same PROVISIONAL baseline as the parent module.
use super::*;
use crate::authorization::{AuthenticationEvidence, DenyAll};

fn define(model: &mut FixedMmsModel, owner: AssociationId) {
    model
        .data_sets_mut()
        .define_dynamic(owner, "shared".into(), vec!["LD0/x".into()])
        .unwrap();
}

fn present(model: &mut FixedMmsModel, owner: AssociationId) -> bool {
    !model.data_sets_mut().dynamic_references(owner).is_empty()
}

#[test]
fn terminal_paths_clean_only_the_bound_owner_and_reclaim_capacity() {
    for terminal in 0..5 {
        let dropped = Rc::default();
        let mut set = set(2);
        let id = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
        let other = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
        let owner = id.association_id();
        let mut model = model();
        *model.data_sets_mut() =
            crate::data_set::DataSetRegistry::new(crate::data_set::DataSetLimits {
                max_total_members: 3,
                ..crate::data_set::DataSetLimits::default()
            })
            .unwrap();
        // Bind by polling, then create state just as service dispatch would.
        set.poll_unsecured(&mut model, context(), 1).unwrap();
        set.poll_unsecured(&mut model, context(), 1).unwrap();
        define(&mut model, owner);
        define(&mut model, other.association_id());
        model
            .data_sets_mut()
            .define_static("static".into(), vec!["LD0/x".into()])
            .unwrap();
        let result = match terminal {
            0 => {
                set.set_deadline(id, 1);
                set.poll_unsecured(&mut model, context(), 1).unwrap()
            }
            1 => {
                set.begin_shutdown(1);
                set.poll_unsecured(&mut model, context(), 1).unwrap()
            }
            2 => set
                .poll_with(&mut model, context(), 1, |_, _| {
                    Ok(MmsPumpStatus::EndOfStream)
                })
                .unwrap(),
            3 => set
                .poll_with(&mut model, context(), 1, |_, _| {
                    Err(FixedConnectionError::Dispatch(
                        openiec61850_mms::runner::MmsDispatchError::Dispatch(
                            openiec61850_mms::server::DispatchError::Handler(
                                crate::fixed_model::FixedModelError::AccessDenied,
                            ),
                        ),
                    ))
                })
                .unwrap(),
            _ => {
                assert!(set.close(id, &mut model));
                assert!(!set.close(id, &mut model));
                ServerPoll::Closed {
                    id,
                    reason: ConnectionClosed::DeadlineElapsed,
                }
            }
        };
        assert!(matches!(result, ServerPoll::Closed {id: closed, ..} if closed == id));
        assert!(!present(&mut model, owner));
        assert!(present(&mut model, other.association_id()));
        assert!(
            model
                .data_sets_mut()
                .visible(owner)
                .any(|set| set.reference == "static")
        );
        assert_eq!(dropped.get(), 1);
        // Removed definitions can be created again without a duplicate/quota leak.
        define(&mut model, owner);
    }
}

fn subject(owner: AssociationId) -> AuthorizationSubject<'static> {
    AuthorizationSubject {
        association: owner,
        principal: None,
        evidence: AuthenticationEvidence::default(),
    }
}

#[test]
fn authorized_cleanup_uses_cached_owner_without_resolving_expired_peer() {
    let dropped = Rc::default();
    let mut set = set(1);
    let id = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    let owner = AssociationId(700);
    let mut model = model();
    set.poll_authorized(&mut model, context(), 1, |_| subject(owner), &DenyAll)
        .unwrap();
    define(&mut model, owner);
    set.set_deadline(id, 1);
    set.poll_authorized(
        &mut model,
        context(),
        1,
        |_| panic!("expired owner must be cached"),
        &DenyAll,
    )
    .unwrap();
    assert!(!present(&mut model, owner));
}

#[test]
fn identity_changes_fail_before_dispatch_and_clean_original_owner() {
    let dropped = Rc::default();
    let mut set = set(1);
    let id = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    let owner = AssociationId(700);
    let replacement = AssociationId(701);
    let mut model = model();
    set.poll_authorized(&mut model, context(), 1, |_| subject(owner), &DenyAll)
        .unwrap();
    define(&mut model, owner);
    define(&mut model, replacement);
    let result = set
        .poll_authorized(&mut model, context(), 1, |_| subject(replacement), &DenyAll)
        .unwrap();
    assert!(
        matches!(result, ServerPoll::Closed { id: closed, reason: ConnectionClosed::Failed(FixedConnectionError::AssociationChanged) } if closed == id)
    );
    assert!(!present(&mut model, owner));
    assert!(present(&mut model, replacement));
}

#[test]
fn cancellation_and_ownership_transfer_preserve_data_sets() {
    let dropped = Rc::default();
    let mut set = set(1);
    let id = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    let owner = id.association_id();
    let mut model = model();
    set.poll_unsecured(&mut model, context(), 1).unwrap();
    define(&mut model, owner);
    let cancel = CancellationToken::default();
    cancel.cancel();
    assert!(matches!(
        set.poll_unsecured(&mut model, OperationContext::new(100, &Clock, &cancel), 1),
        Err(OperationStop::Cancelled)
    ));
    assert!(present(&mut model, owner));
    assert!(matches!(
        set.poll_with(&mut model, context(), 1, |_, _| {
            Err(FixedConnectionError::Connection(
                openiec61850_mms::connection::MmsConnectionError::Framing(
                    openiec61850_osi::TpktStreamError::Stopped(OperationStop::Cancelled),
                ),
            ))
        }),
        Err(OperationStop::Cancelled)
    ));
    assert!(present(&mut model, owner));
    drop(set.remove(id).unwrap());
    assert!(present(&mut model, owner));
    model.disconnect(owner);
    assert!(!present(&mut model, owner));
}
