//! Original protected named-list mutation regressions; denial must preserve the registry.
use super::*;
use crate::authorization::{AuthorizationDecision, AuthorizationDenyReason, AuthorizationRequest};
use core::cell::RefCell;
use openiec61850_mms::error_pdu::decode_confirmed_error;
use openiec61850_mms::variable_access::DeleteScope;
struct Policy {
    denied: Option<&'static str>,
    seen: RefCell<Vec<String>>,
}
impl Policy {
    fn new(denied: Option<&'static str>) -> Self {
        Self {
            denied,
            seen: RefCell::new(Vec::new()),
        }
    }
}
impl AuthorizationPolicy for Policy {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        assert_eq!(request.service, AuthorizedService::DataSetManage);
        assert_eq!(request.subject.association, subject().association);
        self.seen.borrow_mut().push(request.object_reference.into());
        if self.denied == Some(request.object_reference) {
            AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
        } else {
            AuthorizationDecision::Permit
        }
    }
}
fn define_bytes(name: ObjectName<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_define_named_variable_list_request_with_access(
        91,
        &NamedVariableListWithAccess {
            name,
            variables: vec![VariableSpecification {
                name: super::name(b"LLN0$ST$Mod$stVal"),
                alternate_access: None,
            }],
        },
        &mut bytes,
    )
    .unwrap();
    bytes
}
fn delete_bytes(scope: DeleteScope, names: Vec<ObjectName<'_>>, domain: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_delete_named_variable_list_request(
        92,
        &DeleteNamedVariableListRequest {
            scope,
            names,
            domain,
        },
        &mut bytes,
    )
    .unwrap();
    bytes
}
fn assert_denied(bytes: &[u8], id: u32) {
    let error = decode_confirmed_error(bytes).unwrap();
    assert_eq!(error.invoke_id, id);
    assert_eq!(error.service_error.error_class.class, 7);
    assert_eq!(error.service_error.error_class.value, 3);
}
fn install(model: &mut FixedMmsModel, owner: AssociationId, reference: &str) {
    model
        .data_sets
        .define_dynamic(
            owner,
            reference.into(),
            vec!["LD0/LLN0$ST$Mod$stVal".into()],
        )
        .unwrap();
}
#[test]
fn definition_checks_target_before_registry_lookup_without_granting_member_reads() {
    let mut model = model();
    let target = ObjectName::AssociationSpecific(b"new");
    let bytes = define_bytes(target);
    let denied = Policy::new(Some("$AA/new"));
    assert_denied(
        &model
            .dispatch_authorized(&bytes, subject(), &denied)
            .unwrap(),
        91,
    );
    assert_eq!(
        model.data_sets.dynamic_references(subject().association),
        [] as [std::string::String; 0]
    );
    assert_eq!(*denied.seen.borrow(), vec!["$MMS/DataSet", "$AA/new"]);
    let allowed = Policy::new(None);
    model
        .dispatch_authorized(&bytes, subject(), &allowed)
        .unwrap();
    assert!(
        model
            .data_sets
            .resolve(subject().association, "$AA/new")
            .is_some()
    );
    // Existing and absent denied targets produce the same correlated refusal.
    assert_denied(
        &model
            .dispatch_authorized(&bytes, subject(), &denied)
            .unwrap(),
        91,
    );
    // RCB-shaped names still request DataSetManage, never the variable Report mapping.
    model
        .dispatch_authorized(
            &define_bytes(super::name(b"LLN0$RP$set")),
            subject(),
            &allowed,
        )
        .unwrap();
    assert!(allowed.seen.borrow().contains(&"LD0/LLN0$RP$set".into()));
    assert!(
        !allowed
            .seen
            .borrow()
            .iter()
            .any(|name| name.ends_with("stVal"))
    );
}
#[test]
fn explicit_delete_preflights_every_name_and_denied_absent_names_hide_existence() {
    let mut model = model();
    for item in ["$AA/allowed", "$AA/denied"] {
        install(&mut model, subject().association, item);
    }
    let policy = Policy::new(Some("$AA/denied"));
    let bytes = delete_bytes(
        DeleteScope::Specific,
        vec![
            ObjectName::AssociationSpecific(b"allowed"),
            ObjectName::AssociationSpecific(b"denied"),
        ],
        None,
    );
    assert_denied(
        &model
            .dispatch_authorized(&bytes, subject(), &policy)
            .unwrap(),
        92,
    );
    assert_eq!(
        model
            .data_sets
            .dynamic_references(subject().association)
            .len(),
        2
    );
    let missing = Policy::new(Some("$AA/missing"));
    let bytes = delete_bytes(
        DeleteScope::Specific,
        vec![ObjectName::AssociationSpecific(b"missing")],
        None,
    );
    assert_denied(
        &model
            .dispatch_authorized(&bytes, subject(), &missing)
            .unwrap(),
        92,
    );
    policy.seen.borrow_mut().clear();
    let bytes = delete_bytes(
        DeleteScope::Specific,
        vec![ObjectName::AssociationSpecific(b"allowed"); 2],
        None,
    );
    let response = model
        .dispatch_authorized(&bytes, subject(), &policy)
        .unwrap();
    let (id, counts) = decode_delete_named_variable_list_response(&response).unwrap();
    assert_eq!(id, 92);
    assert_eq!(counts.number_matched, 1);
    assert_eq!(counts.number_deleted, 1);
    assert_eq!(
        policy
            .seen
            .borrow()
            .iter()
            .filter(|name| name.as_str() == "$AA/allowed")
            .count(),
        1
    );
    assert!(
        model
            .data_sets
            .resolve(subject().association, "$AA/denied")
            .is_some()
    );
}
#[test]
fn bulk_scopes_are_atomic_owner_isolated_and_do_not_consult_other_owners() {
    for (scope, domain, allowed, denied, foreign) in [
        (
            DeleteScope::Association,
            None,
            "$AA/allowed",
            "$AA/denied",
            "$AA/foreign",
        ),
        (
            DeleteScope::Domain,
            Some(&b"LD0"[..]),
            "LD0/allowed",
            "LD0/denied",
            "LD0/foreign",
        ),
        (
            DeleteScope::Vmd,
            None,
            "$VMD/allowed",
            "$VMD/denied",
            "$VMD/foreign",
        ),
    ] {
        let mut model = model();
        let owner = subject().association;
        install(&mut model, owner, allowed);
        install(&mut model, owner, denied);
        install(&mut model, AssociationId(99), foreign);
        model
            .data_sets
            .define_static("LD0/static".into(), vec!["LD0/LLN0$ST$Mod$stVal".into()])
            .unwrap();
        let policy = Policy::new(Some(denied));
        let bytes = delete_bytes(scope, vec![], domain);
        assert_denied(
            &model
                .dispatch_authorized(&bytes, subject(), &policy)
                .unwrap(),
            92,
        );
        assert_eq!(model.data_sets.dynamic_references(owner).len(), 2);
        assert!(!policy.seen.borrow().iter().any(|name| name == foreign));
        let response = model
            .dispatch_authorized(&bytes, subject(), &Policy::new(None))
            .unwrap();
        let (_, counts) = decode_delete_named_variable_list_response(&response).unwrap();
        assert_eq!(counts.number_matched, 2);
        assert_eq!(counts.number_deleted, 2);
        assert_eq!(
            model.data_sets.dynamic_references(owner),
            [] as [std::string::String; 0]
        );
        assert!(
            model
                .data_sets
                .resolve(AssociationId(99), foreign)
                .is_some()
        );
        assert!(model.data_sets.resolve(owner, "LD0/static").is_some());
    }
}
#[test]
fn denied_management_service_and_malformed_requests_leave_all_sets_unchanged() {
    let mut model = model();
    install(&mut model, subject().association, "$AA/retained");
    let denied = Policy::new(Some("$MMS/DataSet"));
    for (id, bytes) in [
        (91, define_bytes(ObjectName::AssociationSpecific(b"new"))),
        (92, delete_bytes(DeleteScope::Association, vec![], None)),
    ] {
        assert_denied(
            &model
                .dispatch_authorized(&bytes, subject(), &denied)
                .unwrap(),
            id,
        );
        let mut malformed = bytes;
        malformed.pop();
        assert!(
            model
                .dispatch_authorized(&malformed, subject(), &Policy::new(None))
                .is_err()
        );
        assert_eq!(
            model.data_sets.dynamic_references(subject().association),
            vec!["$AA/retained"]
        );
    }
}
