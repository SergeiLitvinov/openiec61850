//! Original wire regressions: discovery authorization precedes all pagination.
use super::*;
use crate::authorization::{AuthorizationDecision, AuthorizationDenyReason, AuthorizationRequest};
use crate::logging::{LogLimits, LogStore};
use core::cell::RefCell;
use openiec61850_mms::journal::JournalLimits;
use openiec61850_mms::variable_access::type_description::TypeDescription;
struct Policy {
    rules: Vec<(AuthorizedService, &'static str)>,
    denied: Option<&'static str>,
    seen: RefCell<Vec<(AuthorizedService, String)>>,
}
impl Policy {
    fn new(rules: Vec<(AuthorizedService, &'static str)>) -> Self {
        Self {
            rules,
            denied: None,
            seen: RefCell::new(Vec::new()),
        }
    }
}
impl AuthorizationPolicy for Policy {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        assert_eq!(request.subject.association, subject().association);
        self.seen
            .borrow_mut()
            .push((request.service, request.object_reference.into()));
        if self.denied != Some(request.object_reference)
            && self.rules.iter().any(|(service, prefix)| {
                *service == request.service && request.object_reference.starts_with(prefix)
            })
        {
            AuthorizationDecision::Permit
        } else {
            AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny)
        }
    }
}
#[test]
fn journal_history_window_requires_log_read_for_all_retained_tags() {
    use super::super::journals::binary_time;
    use openiec61850_mms::journal::{BorrowedJournalCursor, LogHistoryProfile};
    let mut model = fixture();
    let mut store = LogStore::new(LogLimits::default()).unwrap();
    let utc = 1_700_000_000_000;
    for tag in [b"public".as_slice(), b"private".as_slice()] {
        let mut encoded = Vec::new();
        encode_data(
            &Data::Structure(vec![Data::VisibleString(tag), Data::Boolean(true)]),
            &mut encoded,
        )
        .unwrap();
        store.append(utc, 0, &encoded).unwrap();
    }
    model
        .add_journal(
            "LD0/LLN0$journal".into(),
            "configured".into(),
            store,
            JournalLimits::default(),
        )
        .unwrap();
    model.journals[0].tagged = true;
    let time = binary_time(utc).unwrap();
    let id = 1_u64.to_be_bytes();
    let request = JournalHistoryRequest {
        journal: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$journal",
        },
        cursor: BorrowedJournalCursor {
            time: &time,
            entry_id: &id,
        },
        source: b"source",
        history: b"epoch",
        profile: LogHistoryProfile::AppendOnlyRetainedAnchor,
        observed_at_ms: 1,
    };
    let permissions = [
        (AuthorizedService::LogRead, "LD0/LLN0$journal"),
        (AuthorizedService::LogRead, "configured"),
        (AuthorizedService::LogRead, "public"),
        (AuthorizedService::LogRead, "private"),
    ];
    for length in 0..permissions.len() {
        let policy = Policy::new(permissions[..length].to_vec());
        assert!(matches!(
            model.journal_history_snapshot_authorized(request, subject(), &policy),
            Err(FixedModelError::AccessDenied)
        ));
    }
    let policy = Policy::new(permissions.to_vec());
    let snapshot = model
        .journal_history_snapshot_authorized(request, subject(), &policy)
        .unwrap();
    assert_eq!(
        (
            snapshot.retained_from,
            snapshot.next_position,
            snapshot.anchor_position
        ),
        (1, 3, Some(1))
    );
    assert_eq!(
        policy
            .seen
            .borrow()
            .iter()
            .map(|(service, name)| (*service, name.as_str()))
            .collect::<Vec<_>>(),
        permissions,
    );
}

fn request(class: ObjectClass, scope: ObjectScope<'_>, marker: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_get_name_list_request(
        128,
        GetNameListRequest {
            object_class: class,
            object_scope: scope,
            continue_after: marker,
        },
        &mut bytes,
    )
    .unwrap();
    bytes
}
fn query(
    model: &mut FixedMmsModel,
    bytes: &[u8],
    policy: &Policy,
    budget: usize,
) -> (Vec<Vec<u8>>, bool) {
    let response = model
        .dispatch_authorized_inner(bytes, subject(), policy, budget)
        .unwrap();
    let (id, page) =
        decode_get_name_list_response_with_limits(&response, NameListLimits::default()).unwrap();
    assert_eq!(id, 128);
    (
        page.identifiers.iter().map(|s| s.to_vec()).collect(),
        page.more_follows,
    )
}
fn fixture() -> FixedMmsModel {
    let mut encoded = Vec::new();
    encode_data(&Data::Boolean(false), &mut encoded).unwrap();
    FixedMmsModel::new_variables(
        b"test",
        b"discovery",
        b"1",
        [
            ("LD0", "Ahidden"),
            ("LD0", "Bpublic"),
            ("LD0", "Chidden"),
            ("LD0", "Dpublic"),
            ("LD0", "Zhidden"),
            ("Hidden", "Secret"),
        ]
        .into_iter()
        .map(|(domain, item)| FixedVariable {
            domain: domain.as_bytes().to_vec(),
            item: item.as_bytes().to_vec(),
            encoded_value: encoded.clone(),
        })
        .collect(),
        FixedModelLimits::default(),
    )
    .unwrap()
}

#[test]
fn discovery_scan_budget_rejects_partial_pages_and_accepts_exact_limit() {
    use openiec61850_mms::error_pdu::decode_confirmed_error;

    let mut model = fixture();
    model.set_name_list_page_size(1).unwrap();
    model.set_name_list_scan_entries(5).unwrap();
    assert!(model.set_name_list_scan_entries(0).is_err());
    let bytes = request(
        ObjectClass::NamedVariable,
        ObjectScope::DomainSpecific(b"LD0"),
        Some(b"Bpublic"),
    );
    let policy = Policy::new(vec![
        (AuthorizedService::Read, "$MMS/GetNameList"),
        (AuthorizedService::Read, "LD0/"),
    ]);
    let refusal = model
        .dispatch_authorized(&bytes, subject(), &policy)
        .unwrap();
    let error = decode_confirmed_error(&refusal).unwrap();
    assert_eq!(error.invoke_id, 128);
    assert_eq!(
        (
            error.service_error.error_class.class,
            error.service_error.error_class.value
        ),
        (3, 0)
    );
    assert_eq!(
        policy
            .seen
            .borrow()
            .iter()
            .map(|(_, key)| key.as_str())
            .collect::<Vec<_>>(),
        ["$MMS/GetNameList", "LD0/Chidden", "LD0/Dpublic"]
    );

    model.set_name_list_scan_entries(6).unwrap();
    assert_eq!(
        query(&mut model, &bytes, &policy, usize::MAX),
        (vec![b"Chidden".to_vec()], true)
    );
}
#[test]
fn scoped_discovery_does_not_parse_unrelated_set_references() {
    use AuthorizedService::Read;
    let mut model = fixture();
    model
        .data_sets
        .define_static("unscoped".into(), vec![])
        .unwrap();
    let policy = Policy::new(vec![(Read, "$MMS/GetNameList"), (Read, "LD0/Bpublic")]);
    let scope = ObjectScope::DomainSpecific(b"LD0");
    let variables = request(ObjectClass::NamedVariable, scope, None);
    assert_eq!(
        query(&mut model, &variables, &policy, 1024),
        (vec![b"Bpublic".to_vec()], false)
    );
    let sets = request(ObjectClass::NamedVariableList, scope, None);
    assert_eq!(query(&mut model, &sets, &policy, 1024), (vec![], false));
}

#[test]
fn bounded_discovery_keeps_lexical_prefix_when_smallest_name_arrives_last() {
    use AuthorizedService::Read;
    let mut model = fixture();
    model.set_name_list_page_size(1).unwrap();
    model
        .add_variable(
            FixedVariable {
                domain: b"LD0".to_vec(),
                item: b"0late".to_vec(),
                encoded_value: vec![0x83, 1, 0],
            },
            TypeDescription::Boolean,
        )
        .unwrap();
    let policy = Policy::new(vec![
        (Read, "$MMS/GetNameList"),
        (Read, "LD0/0late"),
        (Read, "LD0/Bpublic"),
        (Read, "LD0/Dpublic"),
    ]);
    let scope = ObjectScope::DomainSpecific(b"LD0");
    for (marker, expected, more) in [
        (None, &b"0late"[..], true),
        (Some(&b"0late"[..]), &b"Bpublic"[..], true),
        (Some(&b"Bpublic"[..]), &b"Dpublic"[..], false),
    ] {
        policy.seen.borrow_mut().clear();
        let bytes = request(ObjectClass::NamedVariable, scope, marker);
        assert_eq!(
            query(&mut model, &bytes, &policy, 1024),
            (vec![expected.to_vec()], more)
        );
        assert_eq!(
            policy
                .seen
                .borrow()
                .iter()
                .any(|(_, name)| name == "LD0/Zhidden"),
            !more,
        );
    }
}

#[test]
fn continuation_skips_policy_calls_for_names_before_or_at_marker() {
    use AuthorizedService::Read;
    let mut model = fixture();
    let mut policy = Policy::new(vec![(Read, "$MMS/GetNameList"), (Read, "LD0/")]);
    policy.denied = Some("LD0/Zhidden");
    let bytes = request(
        ObjectClass::NamedVariable,
        ObjectScope::DomainSpecific(b"LD0"),
        Some(b"Chidden"),
    );
    assert_eq!(
        query(&mut model, &bytes, &policy, 1024),
        (vec![b"Dpublic".to_vec()], false)
    );
    assert_eq!(
        *policy.seen.borrow(),
        [
            (Read, "$MMS/GetNameList".into()),
            (Read, "LD0/Dpublic".into()),
            (Read, "LD0/Zhidden".into()),
        ]
    );
}

#[test]
fn hidden_names_never_affect_pages_markers_more_follows_or_byte_budget() {
    use AuthorizedService::Read;
    let mut model = fixture();
    model.set_name_list_page_size(1).unwrap();
    let policy = Policy::new(vec![
        (Read, "$MMS/GetNameList"),
        (Read, "LD0/Bpublic"),
        (Read, "LD0/Dpublic"),
    ]);
    let first = request(
        ObjectClass::NamedVariable,
        ObjectScope::DomainSpecific(b"LD0"),
        None,
    );
    let mut expected = Vec::new();
    encode_get_name_list_response(128, &[b"Bpublic"], true, &mut expected).unwrap();
    assert_eq!(
        query(&mut model, &first, &policy, expected.len()),
        (vec![b"Bpublic".to_vec()], true)
    );
    let mut terminal = Vec::new();
    encode_get_name_list_response(128, &[b"Dpublic"], false, &mut terminal).unwrap();
    let after_hidden = request(
        ObjectClass::NamedVariable,
        ObjectScope::DomainSpecific(b"LD0"),
        Some(b"Chidden"),
    );
    assert_eq!(
        query(&mut model, &after_hidden, &policy, terminal.len()),
        (vec![b"Dpublic".to_vec()], false)
    );
    let final_page = request(
        ObjectClass::NamedVariable,
        ObjectScope::DomainSpecific(b"LD0"),
        Some(b"Dpublic"),
    );
    assert_eq!(
        query(&mut model, &final_page, &policy, terminal.len()),
        (vec![], false)
    );
    let none = Policy::new(vec![(Read, "$MMS/GetNameList")]);
    let mut empty = Vec::new();
    encode_get_name_list_response(128, &[], false, &mut empty).unwrap();
    assert!(matches!(
        model.dispatch_authorized_inner(&first, subject(), &none, empty.len() - 1),
        Err(FixedModelError::ResourceLimit("name-list response bytes"))
    ));
    assert_eq!(*none.seen.borrow(), [(Read, "$MMS/GetNameList".into())]);
    assert_eq!(
        query(&mut model, &first, &none, empty.len()),
        (vec![], false)
    );
    // Explicit trusted dispatch still includes denied names and the original page bound.
    let response = model.dispatch(&first).unwrap();
    let (_, page) =
        decode_get_name_list_response_with_limits(&response, NameListLimits::default()).unwrap();
    assert_eq!(page.identifiers, vec![&b"Ahidden"[..]]);
}
fn install_sets(model: &mut FixedMmsModel) {
    for reference in ["OnlySet/events", "$VMD/public", "$VMD/hidden"] {
        model
            .data_sets
            .define_static(reference.into(), vec!["LD0/Bpublic".into()])
            .unwrap();
    }
    for (owner, reference) in [
        (subject().association, "$AA/mine"),
        (AssociationId(99), "$AA/theirs"),
    ] {
        model
            .data_sets
            .define_dynamic(owner, reference.into(), vec!["LD0/Bpublic".into()])
            .unwrap();
    }
}
fn install_journals(model: &mut FixedMmsModel) {
    for reference in ["OnlyLog/events", "$VMD/log", "$VMD/hiddenLog"] {
        model
            .add_journal(
                reference.into(),
                "LD0/Bpublic".into(),
                LogStore::new(LogLimits::default()).unwrap(),
                JournalLimits::default(),
            )
            .unwrap();
    }
}
#[test]
fn domains_require_a_visible_object_and_include_set_only_and_journal_only_domains() {
    use AuthorizedService::{LogRead, Read};
    let mut model = fixture();
    install_sets(&mut model);
    install_journals(&mut model);
    let policy = Policy::new(vec![
        (Read, "$MMS/GetNameList"),
        (Read, "LD0/Bpublic"),
        (Read, "OnlySet/events"),
        (LogRead, "OnlyLog/events"),
    ]);
    let bytes = request(ObjectClass::Domain, ObjectScope::VmdSpecific, None);
    assert_eq!(
        query(&mut model, &bytes, &policy, 1024),
        (
            vec![b"LD0".to_vec(), b"OnlyLog".to_vec(), b"OnlySet".to_vec()],
            false
        )
    );
    let none = Policy::new(vec![(Read, "$MMS/GetNameList")]);
    assert_eq!(query(&mut model, &bytes, &none, 1024), (vec![], false));
    let response = model.dispatch(&bytes).unwrap();
    let (_, page) =
        decode_get_name_list_response_with_limits(&response, NameListLimits::default()).unwrap();
    assert_eq!(
        page.identifiers,
        vec![&b"Hidden"[..], b"LD0", b"OnlyLog", b"OnlySet"]
    );
}
#[test]
fn domain_discovery_authorizes_each_scoped_set_identity_once() {
    use AuthorizedService::Read;
    let mut model = fixture();
    let owner = subject().association;
    model
        .data_sets
        .define_static("LD0/shared".into(), vec![])
        .unwrap();
    for (association, reference) in [
        (owner, "LD0/shared"),
        (owner, "Other/own"),
        (AssociationId(owner.0 + 1), "LD0/foreign"),
    ] {
        model
            .data_sets
            .define_dynamic(association, reference.into(), vec![])
            .unwrap();
    }
    let bytes = request(
        ObjectClass::NamedVariableList,
        ObjectScope::DomainSpecific(b"LD0"),
        None,
    );
    model.set_name_list_scan_entries(1).unwrap();
    let policy = Policy::new(vec![(Read, "$MMS/GetNameList"), (Read, "LD0/")]);
    assert!(matches!(
        model.dispatch_authorized_inner(&bytes, subject(), &policy, 1024),
        Err(FixedModelError::ResourceLimit(
            super::super::discovery::NAME_LIST_SCAN_ENTRIES
        ))
    ));
    model.set_name_list_scan_entries(2).unwrap();
    for denied in [None, Some("LD0/shared")] {
        let mut policy = Policy::new(vec![(Read, "$MMS/GetNameList"), (Read, "LD0/")]);
        policy.denied = denied;
        let expected = if denied.is_some() {
            vec![]
        } else {
            vec![b"shared".to_vec()]
        };
        assert_eq!(query(&mut model, &bytes, &policy, 1024), (expected, false));
        assert_eq!(
            *policy.seen.borrow(),
            [
                (Read, "$MMS/GetNameList".into()),
                (Read, "LD0/shared".into()),
            ]
        );
    }
}

#[test]
fn named_list_terminal_flag_is_included_in_the_response_budget() {
    use AuthorizedService::Read;

    let mut model = fixture();
    for reference in ["LD0/a", "LD0/b"] {
        model
            .data_sets
            .define_static(reference.into(), vec![])
            .unwrap();
    }
    let scope = ObjectScope::DomainSpecific(b"LD0");
    let first = request(ObjectClass::NamedVariableList, scope, None);
    let next = request(ObjectClass::NamedVariableList, scope, Some(b"a"));
    let policy = Policy::new(vec![(Read, "$MMS/GetNameList"), (Read, "LD0/")]);
    let size = |names: &[&[u8]], more| {
        let mut bytes = Vec::new();
        encode_get_name_list_response(128, names, more, &mut bytes).unwrap();
        bytes.len()
    };

    let terminal = size(&[b"a", b"b"], false);
    assert_eq!(
        query(&mut model, &first, &policy, terminal),
        (vec![b"a".to_vec(), b"b".to_vec()], false)
    );
    assert_eq!(
        query(&mut model, &first, &policy, terminal - 1),
        (vec![b"a".to_vec()], true)
    );

    let one_terminal = size(&[b"b"], false);
    assert_eq!(
        query(&mut model, &next, &policy, one_terminal),
        (vec![b"b".to_vec()], false)
    );
    assert!(matches!(
        model.dispatch_authorized_inner(&next, subject(), &policy, one_terminal - 1),
        Err(FixedModelError::ResourceLimit("name-list response bytes"))
    ));
}

#[test]
fn ordered_named_list_scan_stops_after_visible_lookahead() {
    use AuthorizedService::Read;
    let mut model = fixture();
    let owner = subject().association;
    for reference in ["LD0/b", "LD0/z"] {
        model
            .data_sets
            .define_static(reference.into(), vec![])
            .unwrap();
    }
    for reference in ["LD0/a", "LD0/c"] {
        model
            .data_sets
            .define_dynamic(owner, reference.into(), vec![])
            .unwrap();
    }
    model.set_name_list_page_size(1).unwrap();
    model.set_name_list_scan_entries(2).unwrap();
    let mut policy = Policy::new(vec![(Read, "$MMS/GetNameList"), (Read, "LD0/")]);
    policy.denied = Some("LD0/a");
    let bytes = request(
        ObjectClass::NamedVariableList,
        ObjectScope::DomainSpecific(b"LD0"),
        None,
    );
    assert!(matches!(
        model.dispatch_authorized_inner(&bytes, subject(), &policy, 1024),
        Err(FixedModelError::ResourceLimit(_))
    ));
    model.set_name_list_scan_entries(3).unwrap();
    let mut one_name = Vec::new();
    encode_get_name_list_response(128, &[b"b"], true, &mut one_name).unwrap();
    for (page_size, pdu_budget) in [(1, 1024), (1024, one_name.len())] {
        model.set_name_list_page_size(page_size).unwrap();
        policy.seen.borrow_mut().clear();
        assert_eq!(
            query(&mut model, &bytes, &policy, pdu_budget),
            (vec![b"b".to_vec()], true)
        );
        assert_eq!(
            *policy.seen.borrow(),
            [
                (Read, "$MMS/GetNameList".into()),
                (Read, "LD0/a".into()),
                (Read, "LD0/b".into()),
                (Read, "LD0/c".into()),
            ]
        );
    }
}

#[test]
fn named_list_continuation_spends_budget_only_after_the_marker() {
    use AuthorizedService::Read;
    let mut model = fixture();
    let owner = subject().association;
    for reference in ["LD0/early", "LD0/marker"] {
        model
            .data_sets
            .define_static(reference.into(), vec![])
            .unwrap();
    }
    for (association, reference) in [
        (owner, "LD0/last-before-marker"),
        (owner, "LD0/tail"),
        (AssociationId(owner.0 + 1), "LD0/other"),
    ] {
        model
            .data_sets
            .define_dynamic(association, reference.into(), vec![])
            .unwrap();
    }
    model.set_name_list_scan_entries(1).unwrap();
    for (marker, expected) in [
        (&b"marker"[..], vec![b"tail".to_vec()]),
        (&b"missing"[..], vec![b"tail".to_vec()]),
        (&b"tail"[..], vec![]),
    ] {
        let policy = Policy::new(vec![(Read, "$MMS/GetNameList"), (Read, "LD0/")]);
        let bytes = request(
            ObjectClass::NamedVariableList,
            ObjectScope::DomainSpecific(b"LD0"),
            Some(marker),
        );
        assert_eq!(query(&mut model, &bytes, &policy, 1024), (expected, false));
        let seen = policy.seen.borrow();
        assert_eq!(seen.len(), if marker == b"tail" { 1 } else { 2 });
        assert_eq!(seen[0].1, "$MMS/GetNameList");
        if let Some((_, reference)) = seen.get(1) {
            assert_eq!(reference, "LD0/tail");
        }
    }
}

#[test]
fn named_sets_keep_scope_and_ownership_and_journals_use_log_read_permission() {
    use AuthorizedService::{LogRead, Read};
    let mut model = fixture();
    install_sets(&mut model);
    install_journals(&mut model);
    let policy = Policy::new(vec![
        (Read, "$MMS/GetNameList"),
        (Read, "$VMD/public"),
        (Read, "$AA/"),
        (Read, "$VMD/hiddenLog"),
        (LogRead, "$VMD/log"),
    ]);
    assert_eq!(
        query(
            &mut model,
            &request(
                ObjectClass::NamedVariableList,
                ObjectScope::VmdSpecific,
                None
            ),
            &policy,
            1024
        ),
        (vec![b"public".to_vec()], false)
    );
    assert_eq!(
        query(
            &mut model,
            &request(
                ObjectClass::NamedVariableList,
                ObjectScope::AssociationSpecific,
                None
            ),
            &policy,
            1024
        ),
        (vec![b"mine".to_vec()], false)
    );
    assert!(
        !policy
            .seen
            .borrow()
            .iter()
            .any(|(_, name)| name == "$AA/theirs")
    );
    assert_eq!(
        query(
            &mut model,
            &request(ObjectClass::Journal, ObjectScope::VmdSpecific, None),
            &policy,
            1024
        ),
        (vec![b"log".to_vec()], false)
    );
    assert_eq!(
        query(
            &mut model,
            &request(
                ObjectClass::NamedVariableList,
                ObjectScope::DomainSpecific(b"OnlySet"),
                None
            ),
            &policy,
            1024
        ),
        (vec![], false)
    );
}
fn report_model(base: &[u8], class: crate::reporting::ReportClass) -> FixedMmsModel {
    use crate::reporting::{ReportConfig, ReportLimits, TriggerOptions};
    let mut model = fixture();
    model
        .data_sets
        .define_static("LD0/events".into(), vec!["LD0/Bpublic".into()])
        .unwrap();
    model
        .add_report_control(
            b"LD0",
            base,
            ReportConfig {
                report_id: "events".into(),
                data_set: "LD0/events".into(),
                class,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::none(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    model
}
#[test]
fn virtual_report_names_use_report_permissions_and_field_denials_are_independent() {
    use AuthorizedService::{Read, Report};
    let mut model = report_model(b"LLN0$RP$events", crate::reporting::ReportClass::Unbuffered);
    let mut policy = Policy::new(vec![
        (Read, "$MMS/GetNameList"),
        (Report, "LD0/LLN0$RP$events$"),
    ]);
    policy.denied = Some("LD0/LLN0$RP$events$RptID");
    let bytes = request(
        ObjectClass::NamedVariable,
        ObjectScope::DomainSpecific(b"LD0"),
        None,
    );
    let (names, more) = query(&mut model, &bytes, &policy, 4096);
    assert!(!more);
    assert_ne!(names, [] as [std::vec::Vec<u8>; 0]);
    assert!(
        names
            .iter()
            .all(|name| name.starts_with(b"LLN0$RP$events$") && name != b"LLN0$RP$events$RptID")
    );
    assert!(names.contains(&b"LLN0$RP$events$RptEna".to_vec()));
    assert!(
        policy
            .seen
            .borrow()
            .iter()
            .any(|(service, name)| *service == Report && name.ends_with("$RptID"))
    );
    assert_eq!(
        query(
            &mut model,
            &request(ObjectClass::Domain, ObjectScope::VmdSpecific, None),
            &policy,
            4096
        ),
        (vec![b"LD0".to_vec()], false)
    );
    let domain_request = request(ObjectClass::Domain, ObjectScope::VmdSpecific, None);
    for (wire, expected) in [
        (bytes.as_slice(), b"LLN0$RP$events".as_slice()),
        (&domain_request, b"LD0"),
    ] {
        let response = model
            .names_permitted(wire, subject().association, 4096, |_, name| {
                name == ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"LLN0$RP$events",
                }
            })
            .unwrap();
        let (_, page) =
            decode_get_name_list_response_with_limits(&response, NameListLimits::default())
                .unwrap();
        assert_eq!(page.identifiers, [expected]);
        assert!(!page.more_follows);
    }
}

#[test]
fn report_read_permissions_cover_components_branches_and_named_lists() {
    use super::aggregate_authorization::{results, wire_read};
    use crate::reporting::ReportClass;
    use openiec61850_mms::variable_access::AlternateAccessBranch;

    for (base, class, denied) in [
        (
            b"LLN0$RP$events".as_slice(),
            ReportClass::Unbuffered,
            "LD0/LLN0$RP$events$RptID",
        ),
        (
            b"LLN0$BR$events",
            ReportClass::Buffered,
            "LD0/LLN0$BR$events$RptID",
        ),
    ] {
        let mut model = report_model(base, class);
        model.set_branch_access_policy(BranchAccessPolicy::OrderedStructure);
        let reference = object_reference(name(base)).unwrap();
        model
            .data_sets
            .define_static("LD0/list".into(), vec![reference])
            .unwrap();
        let mut policy = Policy::new(vec![
            (AuthorizedService::Report, "LD0/LLN0$"),
            (AuthorizedService::Read, "LD0/list"),
        ]);
        policy.denied = Some(denied);
        let branch =
            |field| AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Component(field)]);
        let selections = [
            None,
            Some(AlternateAccess::Component(b"RptID")),
            Some(AlternateAccess::Branches(vec![
                branch(b"RptEna"),
                branch(b"RptID"),
            ])),
            Some(AlternateAccess::Component(b"RptEna")),
            Some(AlternateAccess::Component(b"Missing")),
        ];
        let variables = VariableAccess::ListOfVariableSpecifications(
            selections
                .into_iter()
                .map(|alternate_access| VariableSpecification {
                    name: name(base),
                    alternate_access,
                })
                .collect(),
        );
        let reply = wire_read(&mut model, variables, &policy);
        assert_eq!(
            results(&reply),
            vec![
                AccessResult::Failure(OBJECT_ACCESS_DENIED),
                AccessResult::Failure(OBJECT_ACCESS_DENIED),
                AccessResult::Failure(OBJECT_ACCESS_DENIED),
                AccessResult::Success(Data::Boolean(false)),
                AccessResult::Failure(OBJECT_NON_EXISTENT),
            ]
        );
        let list = VariableAccess::VariableListName(name(b"list"));
        let reply = wire_read(&mut model, list.clone(), &policy);
        assert_eq!(
            results(&reply),
            vec![AccessResult::Failure(OBJECT_ACCESS_DENIED)]
        );
        policy.denied = None;
        let reply = wire_read(&mut model, list, &policy);
        assert!(matches!(
            results(&reply).as_slice(),
            [AccessResult::Success(Data::Structure(_))]
        ));
    }
}

#[test]
fn report_metadata_requires_every_disclosed_field_and_rechecks_after_revocation() {
    use super::aggregate_authorization::{set_request, type_request};
    use crate::{data_set::DataSetMember, reporting::ReportClass};
    use openiec61850_mms::variable_access::type_description::{TypeLimits, decode_response};

    for (base, class, restricted) in [
        (
            b"LLN0$RP$events".as_slice(),
            ReportClass::Unbuffered,
            "LD0/LLN0$RP$events$RptID",
        ),
        (
            b"LLN0$BR$events",
            ReportClass::Buffered,
            "LD0/LLN0$BR$events$RptID",
        ),
    ] {
        let mut model = report_model(base, class);
        let reference = object_reference(name(base)).unwrap();
        let members = [b"RptEna".as_slice(), b"RptID"].map(|field| {
            DataSetMember::new(reference.clone(), Some(&AlternateAccess::Component(field))).unwrap()
        });
        model
            .data_sets
            .define_static_with_access("LD0/list".into(), members.to_vec())
            .unwrap();
        model
            .data_sets
            .define_static_with_access("LD0/public".into(), vec![members[0].clone()])
            .unwrap();
        let mut policy = Policy::new(vec![
            (AuthorizedService::Read, "$MMS/DataSet"),
            (AuthorizedService::Read, "LD0/"),
            (AuthorizedService::Report, "LD0/"),
        ]);
        let schema = type_request(base);
        let mixed = set_request(b"list");
        for denial in [None, Some(restricted), None] {
            policy.denied = denial;
            let schema_reply = model
                .dispatch_authorized(&schema, subject(), &policy)
                .unwrap();
            let list_reply = model
                .dispatch_authorized(&mixed, subject(), &policy)
                .unwrap();
            if denial.is_some() {
                assert_eq!(schema_reply, type_attributes::error(81, 7, 3));
                assert_eq!(list_reply, type_attributes::error(82, 7, 3));
            } else {
                let (_, attributes) =
                    decode_response(&schema_reply, TypeLimits::default()).unwrap();
                assert!(matches!(
                    attributes.description,
                    TypeDescription::Structure(_)
                ));
                let (_, attributes) =
                    decode_get_named_variable_list_attributes_response_with_access(&list_reply)
                        .unwrap();
                assert_eq!(attributes.variables.len(), 2);
            }
            let public_reply = model
                .dispatch_authorized(&set_request(b"public"), subject(), &policy)
                .unwrap();
            let (_, attributes) =
                decode_get_named_variable_list_attributes_response_with_access(&public_reply)
                    .unwrap();
            assert_eq!(
                attributes.variables[0].alternate_access,
                Some(AlternateAccess::Component(b"RptEna"))
            );
        }
    }
}
