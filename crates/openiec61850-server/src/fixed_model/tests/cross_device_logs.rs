//! Original cross-domain journal scenarios; queued for the combined regression pass.
use super::aggregate_authorization::aggregate_model;
use super::*;
use crate::logging::{LogLimits, LogStore};
use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
use openiec61850_mms::journal::JournalLimits;
use openiec61850_scl::{
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the complete service lifecycle"
)]
fn hosted_journal_paginates_at_the_exact_response_budget() {
    use crate::authorization::{
        AuthorizationDecision, AuthorizationPolicy, AuthorizationRequest, AuthorizationSubject,
    };
    use openiec61850_mms::{
        error_pdu::{ErrorClass, decode_confirmed_error},
        journal::{
            JournalCursor, JournalQuery, JournalStop, decode_read_journal, encode_read_journal,
        },
    };

    const TIME: u64 = 1_700_000_000_000;
    const REFERENCE: &str = "LD0/LLN0$log";
    const INVOKE_ID: u32 = 128;

    struct Permit;
    impl AuthorizationPolicy for Permit {
        fn authorize(&self, _: AuthorizationRequest<'_>) -> AuthorizationDecision {
            AuthorizationDecision::Permit
        }
    }
    let association = crate::report_control::AssociationId(1);
    let subject = AuthorizationSubject {
        association,
        principal: None,
        evidence: crate::authorization::AuthenticationEvidence::default(),
    };
    let limits = JournalLimits::default();
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$log",
    };
    let request = |stop, after: Option<&JournalCursor>| {
        let mut wire = Vec::new();
        encode_read_journal(
            INVOKE_ID,
            JournalQuery {
                name,
                start: None,
                stop,
                variables: &[],
                after,
            },
            limits,
            &mut wire,
        )
        .unwrap();
        wire
    };
    for tagged in [false, true] {
        let mut model = model();
        model
            .add_journal(
                REFERENCE.into(),
                "LD0/LLN0$ST$Ind$stVal".into(),
                LogStore::new(LogLimits::default()).unwrap(),
                limits,
            )
            .unwrap();
        model.journals[0].tagged = tagged;
        for value in [true, false] {
            model
                .append_journal(REFERENCE, TIME, 0, &Data::Boolean(value))
                .unwrap();
        }
        let terminal = model
            .dispatch_association(&request(Some(JournalStop::Entries(1)), None), association)
            .unwrap();
        let continued_budget = terminal.len() + 3;
        model.journals[0].limits.max_pdu_size = continued_budget;
        for (stop, first, second) in [(None, 1_u64, 2_u64), (Some(JournalStop::Entries(-2)), 2, 1)]
        {
            let initial = request(stop, None);
            let denied = model
                .dispatch_association_with_response_limit(&initial, association, terminal.len())
                .unwrap();
            let denied = decode_confirmed_error(&denied).unwrap();
            assert_eq!(denied.invoke_id, INVOKE_ID);
            assert_eq!(
                denied.service_error.error_class,
                ErrorClass { class: 3, value: 0 }
            );

            let wire = model
                .dispatch_authorized_with_response_limit(
                    &initial,
                    subject,
                    &Permit,
                    continued_budget,
                )
                .unwrap();
            assert_eq!(wire.len(), continued_budget);
            let (_, page) = decode_read_journal(&wire, limits).unwrap();
            assert!(page.more_follows);
            let [entry] = page.entries.as_slice() else {
                panic!("exact budget fits one continued entry")
            };
            assert_eq!(entry.cursor.entry_id, first.to_be_bytes());

            let remaining = stop.map(|_| JournalStop::Entries(-1));
            let wire = model
                .dispatch_authorized_with_response_limit(
                    &request(remaining, Some(&entry.cursor)),
                    subject,
                    &Permit,
                    terminal.len(),
                )
                .unwrap();
            assert_eq!(wire.len(), terminal.len());
            let (_, page) = decode_read_journal(&wire, limits).unwrap();
            assert!(!page.more_follows);
            let [entry] = page.entries.as_slice() else {
                panic!("exact budget fits one terminal entry")
            };
            assert_eq!(entry.cursor.entry_id, second.to_be_bytes());
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the full lifecycle with the same retained state"
)]
fn journal_history_snapshot_tracks_real_wire_cursors_through_eviction() {
    use openiec61850_mms::journal::{
        BorrowedJournalCursor, JournalQuery, LogHistoryProfile, LogHistoryReason, LogHistoryStatus,
        decode_read_journal, encode_read_journal,
    };

    const TIME: u64 = 1_700_000_000_000;
    let mut model = model();
    model
        .add_journal(
            "LD0/LLN0$log".into(),
            "value".into(),
            LogStore::new(LogLimits {
                max_entries: 2,
                ..Default::default()
            })
            .unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    for value in [true, false] {
        model
            .append_journal("LD0/LLN0$log", TIME, 0, &Data::Boolean(value))
            .unwrap();
    }
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$log",
    };
    let limits = JournalLimits::default();
    let mut wire = Vec::new();
    encode_read_journal(
        1,
        JournalQuery {
            name,
            start: None,
            stop: None,
            variables: &[],
            after: None,
        },
        limits,
        &mut wire,
    )
    .unwrap();
    let reply = model
        .dispatch_association(&wire, crate::report_control::AssociationId(1))
        .unwrap();
    let (_, page) = decode_read_journal(&reply, limits).unwrap();
    let [first, second] = page.entries.as_slice() else {
        panic!("two retained wire entries")
    };
    assert_eq!(first.cursor.time, second.cursor.time);
    let first = BorrowedJournalCursor {
        time: &first.cursor.time,
        entry_id: &first.cursor.entry_id,
    };
    let second = BorrowedJournalCursor {
        time: &second.cursor.time,
        entry_id: &second.cursor.entry_id,
    };
    let observe = |model: &FixedMmsModel, cursor, now| {
        model
            .journal_history_snapshot(
                name,
                cursor,
                b"source",
                b"epoch-1",
                LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
                now,
            )
            .unwrap()
    };
    let baseline = observe(&model, first, 1);
    assert_eq!(
        (
            baseline.retained_from,
            baseline.next_position,
            baseline.anchor_position
        ),
        (1, 3, Some(1))
    );
    let wrong_time = super::super::journals::binary_time(TIME + 1).unwrap();
    assert_eq!(
        observe(
            &model,
            BorrowedJournalCursor {
                time: &wrong_time,
                ..first
            },
            1
        )
        .anchor_position,
        None
    );

    model
        .append_journal("LD0/LLN0$log", TIME, 0, &Data::Boolean(true))
        .unwrap();
    let advanced = observe(&model, second, 2);
    assert_eq!(
        (
            advanced.retained_from,
            advanced.next_position,
            advanced.anchor_position
        ),
        (2, 4, Some(2))
    );
    assert_eq!(baseline.validate_advance(advanced, 1, 2, 0), Ok(()));
    assert_eq!(observe(&model, first, 2).anchor_position, None);

    model
        .append_journal("LD0/LLN0$log", TIME, 0, &Data::Boolean(false))
        .unwrap();
    let missing = observe(&model, first, 3);
    let assessment = baseline.assess_resume(Some(missing), 3, 0);
    assert_eq!(
        (assessment.status, assessment.reason),
        (
            LogHistoryStatus::LossDetected,
            LogHistoryReason::UnreadRecordsEvicted
        )
    );
}

fn xml() -> String {
    include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace("<DataSet name=", "<LogControl name=\"remote\" datSet=\"events\" ldInst=\"LD1\" logName=\"eventsLog\" logEna=\"true\"><TrgOps dchg=\"true\"/></LogControl><DataSet name=")
        .replace("</LDevice></Server>", "</LDevice><LDevice inst=\"LD1\" ldName=\"History\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"><Log name=\"eventsLog\"/></LN0></LDevice></Server>")
}
fn build(xml: &str) -> Result<FixedMmsModel, crate::scl_model::SclBuildError> {
    fixed_model_from_document(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"test",
        b"logs",
        b"1",
        SclBuildLimits::default(),
    )
}
fn source(item: &[u8]) -> VariableSpecification<'_> {
    VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: item,
        },
        alternate_access: None,
    }
}
#[test]
fn scl_resolves_declared_cross_device_journal_using_target_ld_name() {
    let mut model = build(&xml()).unwrap();
    assert_eq!(model.journals.len(), 1);
    assert_eq!(model.journals[0].reference, "History/LLN0$eventsLog");
    assert_eq!(model.logs[0].journal, Some(0));
    assert_eq!(
        model.read_local(&source(b"LLN0$LG$remote$LogRef")),
        AccessResult::Success(Data::VisibleString(b"History/LLN0$eventsLog"))
    );
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        model
            .update_local(&source(b"LLN0$ST$Mod$stVal"), &Data::Boolean(true))
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(model.journals[0].store.entries().len(), 1);
    assert_eq!(
        model.logs[0].set.as_ref().unwrap().members,
        vec!["TestIEDLD0/LLN0$ST$Mod$stVal"]
    );
}
#[test]
fn scl_shared_journal_returns_each_producers_reason_setting() {
    use openiec61850_mms::{
        journal::{JournalQuery, decode_read_journal, encode_read_journal},
        runner::OwnedData,
    };
    let source_xml = xml().replace("<DataSet name=", r#"<LogControl name="plain" datSet="events" ldInst="LD1" logName="eventsLog" reasonCode="0"><TrgOps dchg="true"/></LogControl><DataSet name="#);
    assert!(build(&source_xml.replace(r#"reasonCode="0""#, r#"reasonCode="no""#)).is_err());
    let mut model = build(&source_xml).unwrap();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model
        .update_local(&source(b"LLN0$ST$Mod$stVal"), &Data::Boolean(true))
        .unwrap();
    let mut request = Vec::new();
    let limits = JournalLimits::default();
    encode_read_journal(
        1,
        JournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"History",
                item_id: b"LLN0$eventsLog",
            },
            start: None,
            stop: None,
            variables: &[],
            after: None,
        },
        limits,
        &mut request,
    )
    .unwrap();
    let wire = model
        .dispatch_association(&request, crate::report_control::AssociationId(1))
        .unwrap();
    let (_, page) = decode_read_journal(&wire, limits).unwrap();
    assert_eq!(page.entries.len(), 2);
    let expected = [
        OwnedData::Structure(vec![
            OwnedData::Boolean(true),
            OwnedData::BitString {
                unused_bits: 2,
                bytes: vec![64],
            },
        ]),
        OwnedData::Boolean(true),
    ];
    for (entry, value) in page.entries.iter().zip(expected) {
        assert_eq!(entry.variables.len(), 1);
        assert_eq!(entry.variables[0].tag, b"TestIEDLD0/LLN0$ST$Mod$stVal");
        assert_eq!(entry.variables[0].value, value);
    }
}

#[test]
fn scl_cross_device_producers_share_the_target_journal_and_entry_metadata() {
    let xml = xml().replace(
        "<Log name=\"eventsLog\"/>",
        "<Log name=\"eventsLog\"/><LogControl name=\"observer\" logName=\"eventsLog\" logEna=\"false\"/>",
    );
    let mut model = build(&xml).unwrap();
    assert_eq!(model.journals.len(), 1);
    assert_eq!(model.logs.len(), 2);
    assert!(model.logs.iter().all(|log| log.journal == Some(0)));
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        model
            .update_local(&source(b"LLN0$ST$Mod$stVal"), &Data::Boolean(true))
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(model.journals[0].store.entries().len(), 1);
    assert_eq!(metadata(&model, 0), metadata(&model, 1));
}

#[test]
fn trusted_updates_cannot_desynchronize_cross_device_log_metadata() {
    let mut model = build(&xml()).unwrap();
    let reference = source(b"LLN0$LG$remote$LogRef");
    let forged = Data::VisibleString(b"History/LLN0$other");
    assert_eq!(
        model.update_local(&reference, &forged).unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert!(
        model
            .update_batch(&[
                (source(b"LLN0$ST$Mod$stVal"), Data::Boolean(true)),
                (reference.clone(), forged.clone()),
            ])
            .is_err()
    );
    assert!(matches!(
        model.set_substitution(reference.name, Some(&forged)),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(
        model.read_local(&reference),
        AccessResult::Success(Data::VisibleString(b"History/LLN0$eventsLog"))
    );
    assert_eq!(model.logs[0].journal, Some(0));
    assert_eq!(model.journals[0].store.entries().len(), 0);
    assert_eq!(
        model.read_local(&source(b"LLN0$ST$Mod$stVal")),
        AccessResult::Success(Data::Boolean(false))
    );
}

#[test]
fn local_and_remote_log_configuration_share_validation() {
    let mut model = build(&xml()).unwrap();
    let period = source(b"LLN0$LG$remote$IntgPd");
    let enabled = source(b"LLN0$LG$remote$LogEna");
    let triggers = source(b"LLN0$LG$remote$TrgOps");
    assert_eq!(
        model.update_local(&period, &Data::Unsigned(500)).unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        model
            .write_remote(&period, &Data::Unsigned(500), AssociationId(1))
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        model.update_local(&enabled, &Data::Boolean(false)).unwrap(),
        WriteResult::Success
    );
    let reserved = Data::BitString(openiec61850_mms::BitString {
        unused_bits: 2,
        bytes: &[0x80],
    });
    assert_eq!(
        model.update_local(&triggers, &reserved).unwrap(),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    assert_eq!(
        model
            .write_remote(&triggers, &reserved, AssociationId(1))
            .unwrap(),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    assert_eq!(
        model.update_local(&period, &Data::Unsigned(500)).unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&period),
        AccessResult::Success(Data::Unsigned(500))
    );
}

#[test]
fn idempotent_log_enable_preserves_integrity_deadline_and_period_change_restarts_it() {
    let input = xml()
        .replace("logEna=\"true\"", "logEna=\"true\" intgPd=\"100\"")
        .replace("<TrgOps dchg=\"true\"/>", "<TrgOps period=\"true\"/>");
    let mut model = build(&input).unwrap();
    let enable = source(b"LLN0$LG$remote$LogEna");
    let period = source(b"LLN0$LG$remote$IntgPd");
    let owner = AssociationId(1);
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model.set_time(99);
    assert_eq!(
        model
            .write_remote(&enable, &Data::Boolean(true), owner)
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(model.journals[0].store.entries().len(), 0);
    model.poll_logs(100).unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 1);

    model.set_time(120);
    for (spec, value) in [
        (&enable, Data::Boolean(false)),
        (&period, Data::Unsigned(50)),
        (&enable, Data::Boolean(true)),
    ] {
        assert_eq!(
            model.write_remote(spec, &value, owner).unwrap(),
            WriteResult::Success
        );
    }
    model.poll_logs(169).unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 1);
    model.poll_logs(170).unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 2);
}

#[test]
fn scl_cross_device_log_target_uses_prefix_class_and_instance() {
    let xml = xml()
        .replace("ldInst=\"LD1\" logName", "ldInst=\"LD1\" prefix=\"Bay\" lnClass=\"GGIO\" lnInst=\"2\" logName")
        .replace("<Log name=\"eventsLog\"/></LN0></LDevice>", "<Log name=\"eventsLog\"/></LN0><LN prefix=\"Bay\" lnClass=\"GGIO\" inst=\"2\" lnType=\"ggio\"><Log name=\"eventsLog\"/></LN></LDevice>")
        .replace("</DataTypeTemplates>", "<LNodeType id=\"ggio\" lnClass=\"GGIO\"><DO name=\"Mod\" type=\"sps\"/></LNodeType></DataTypeTemplates>");
    let model = build(&xml).unwrap();
    assert_eq!(model.journals.len(), 2);
    assert_eq!(
        model.read_local(&source(b"LLN0$LG$remote$LogRef")),
        AccessResult::Success(Data::VisibleString(b"History/BayGGIO2$eventsLog"))
    );
    assert!(build(&xml.replace("lnInst=\"2\" logName", "lnInst=\"3\" logName")).is_err());
}

#[test]
fn scl_rejects_unresolved_or_ambiguous_log_targets_before_exposing_model() {
    let original = xml();
    for invalid in [
        original.replace("ldInst=\"LD1\"", "ldInst=\"missing\""),
        original.replace("logName=\"eventsLog\"", "logName=\"missing\""),
        original.replace(
            "<Log name=\"eventsLog\"/>",
            "<Log name=\"eventsLog\"/><Log name=\"eventsLog\"/>",
        ),
    ] {
        assert!(build(&invalid).is_err());
    }
}

#[test]
fn scl_omitted_log_name_uses_scoped_general_log_and_real_cross_device_producer() {
    let xml = xml()
        .replace("logName=\"eventsLog\"", "logName=\"GeneralLog\"")
        .replace("<Log name=\"eventsLog\"/>", "<Log/>");
    let mut model = build(&xml).unwrap();
    assert_eq!(model.journals.len(), 1);
    assert_eq!(model.journals[0].reference, "History/LLN0$GeneralLog");
    assert_eq!(
        model.read_local(&source(b"LLN0$LG$remote$LogRef")),
        AccessResult::Success(Data::VisibleString(b"History/LLN0$GeneralLog"))
    );
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        model
            .update_local(&source(b"LLN0$ST$Mod$stVal"), &Data::Boolean(true))
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(model.journals[0].store.entries().len(), 1);
}

#[test]
fn scl_general_log_identity_collisions_and_explicit_empty_names_reject_atomic_construction() {
    let original = xml().replace("logName=\"eventsLog\"", "logName=\"GeneralLog\"");
    for (replacement, expected) in [
        ("<Log/><Log/>", "duplicate scoped Log identity"),
        (
            "<Log/><Log name=\"GeneralLog\"/>",
            "duplicate scoped Log identity",
        ),
        (
            "<Log name=\"\"/>",
            "empty Log/name is outside the selected runtime profile",
        ),
    ] {
        let invalid = original.replace("<Log name=\"eventsLog\"/>", replacement);
        let error = build(&invalid).err().expect("invalid Log identity");
        let crate::scl_model::SclBuildError::Reference { span, detail } = error else {
            panic!("expected scoped runtime Log diagnostic");
        };
        assert!(invalid[span.start..span.end].contains("Log"));
        assert_eq!(detail, expected);
    }
}

#[test]
fn scl_general_log_identity_remains_distinct_between_logical_devices() {
    let original = xml()
        .replace("logName=\"eventsLog\"", "logName=\"GeneralLog\"")
        .replace("<Log name=\"eventsLog\"/>", "<Log/>")
        .replace("<DataSet name=", "<Log/><DataSet name=");
    let model = build(&original).unwrap();
    assert_eq!(model.journals.len(), 2);
    assert!(
        model
            .journals
            .iter()
            .any(|log| log.reference == "TestIEDLD0/LLN0$GeneralLog")
    );
    assert!(
        model
            .journals
            .iter()
            .any(|log| log.reference == "History/LLN0$GeneralLog")
    );
    assert_eq!(
        model.read_local(&source(b"LLN0$LG$remote$LogRef")),
        AccessResult::Success(Data::VisibleString(b"History/LLN0$GeneralLog"))
    );
}

#[test]
fn scl_empty_log_target_stays_disabled_without_creating_a_journal() {
    let input = xml()
        .replace("logName=\"eventsLog\"", "logName=\"\"")
        .replace("logEna=\"true\"", "logEna=\"false\"")
        .replace("<Log name=\"eventsLog\"/>", "");
    let mut model = build(&input).unwrap();
    assert!(model.journals.is_empty());
    assert_eq!(model.logs[0].journal, None);
    assert_eq!(
        model.read_local(&source(b"LLN0$LG$remote$LogRef")),
        AccessResult::Success(Data::VisibleString(b""))
    );
    assert_eq!(
        model
            .update_local(&source(b"LLN0$LG$remote$LogEna"), &Data::Boolean(true))
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        model.read_local(&source(b"LLN0$LG$remote$LogEna")),
        AccessResult::Success(Data::Boolean(false))
    );
    assert!(build(&input.replace("logEna=\"false\"", "logEna=\"true\"")).is_err());
    for language in [
        openiec61850_scl::generator::Language::Rust,
        openiec61850_scl::generator::Language::C,
    ] {
        model
            .generate_static_model_source(
                language,
                openiec61850_scl::generator::GeneratorLimits::default(),
            )
            .unwrap_or_else(|error| panic!("{language:?}: {error:?}"));
    }
}

#[test]
fn scl_log_without_data_set_stays_disabled_and_exports_without_a_placeholder() {
    for replacement in ["", "datSet=\"\""] {
        let input = xml()
            .replace(
                "name=\"remote\" datSet=\"events\"",
                &format!("name=\"remote\" {replacement}"),
            )
            .replace("logEna=\"true\"", "logEna=\"false\"");
        let mut model = build(&input).unwrap();
        assert!(model.logs[0].set.is_none() && model.logs[0].values.is_empty());
        assert_eq!(
            model.read_local(&source(b"LLN0$LG$remote$DatSet")),
            AccessResult::Success(Data::VisibleString(b""))
        );
        assert_eq!(
            model
                .update_local(&source(b"LLN0$LG$remote$LogEna"), &Data::Boolean(true))
                .unwrap(),
            WriteResult::Failure(OBJECT_ACCESS_DENIED)
        );
        model.poll_logs(1).unwrap();
        for language in [
            openiec61850_scl::generator::Language::Rust,
            openiec61850_scl::generator::Language::C,
        ] {
            model
                .generate_static_model_source(
                    language,
                    openiec61850_scl::generator::GeneratorLimits::default(),
                )
                .unwrap();
        }
        assert!(build(&input.replace("logEna=\"false\"", "logEna=\"true\"")).is_err());
    }
}

#[test]
fn absent_log_set_late_binding_detaches_observer_and_preserves_journal_history() {
    let mut model = aggregate_model();
    model
        .add_log_control(b"LD0", b"LLN0$LG$idle", "", "History/LLN0$events", 0, 64)
        .unwrap();
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$LG$idle",
    };
    assert!(model.logs[0].set.is_none());
    model.poll_logs(0).unwrap();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$events".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    model
        .rebind_log_controls(&[(name, "LD0/LLN0$events", "History/LLN0$events")])
        .unwrap();
    let ena = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$LG$idle$LogEna",
        },
        alternate_access: None,
    };
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        model.update_local(&ena, &Data::Boolean(true)).unwrap(),
        WriteResult::Success
    );
    model
        .update_local(
            &VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"MMXU1$ST$Obj$Public",
                },
                alternate_access: None,
            },
            &Data::Boolean(true),
        )
        .unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 1);
    assert!(
        model
            .rebind_log_controls(&[(name, "", "History/LLN0$events")])
            .is_err()
    );
    model.update_local(&ena, &Data::Boolean(false)).unwrap();
    model
        .rebind_log_controls(&[(name, "", "History/LLN0$events")])
        .unwrap();
    assert!(model.logs[0].set.is_none() && model.logs[0].values.is_empty());
    assert_eq!(model.journals[0].store.entries().len(), 1);
    model
        .remove_data_sets(&[(crate::data_set::DataSetScope::Static, "LD0/LLN0$events")])
        .unwrap();
    assert_eq!(
        model.update_local(&ena, &Data::Boolean(true)).unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    model.poll_logs(1).unwrap();
}

#[test]
fn unbound_log_late_attachment_detachment_and_journal_removal_preserve_history() {
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$events".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    model
        .add_log_control(b"LD0", b"LLN0$LG$idle", "LD0/LLN0$events", "", 0, 64)
        .unwrap();
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$LG$idle",
    };
    let ena = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$LG$idle$LogEna",
        },
        alternate_access: None,
    };
    assert!(model.journals.is_empty());
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model
        .update_local(
            &VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"MMXU1$ST$Obj$Public",
                },
                alternate_access: None,
            },
            &Data::Boolean(true),
        )
        .unwrap();
    model.poll_logs(1).unwrap();
    assert!(model.journals.is_empty());
    model
        .add_journal(
            "History/LLN0$events".into(),
            "History/LLN0$events".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    model
        .rebind_log_controls(&[(name, "LD0/LLN0$events", "History/LLN0$events")])
        .unwrap();
    assert_eq!(model.logs[0].journal, Some(0));
    assert_eq!(
        model.update_local(&ena, &Data::Boolean(true)).unwrap(),
        WriteResult::Success
    );
    model
        .update_local(
            &VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"MMXU1$ST$Obj$Public",
                },
                alternate_access: None,
            },
            &Data::Boolean(false),
        )
        .unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 1);
    assert!(
        model
            .rebind_log_controls(&[(name, "LD0/LLN0$events", "")])
            .is_err()
    );
    model.update_local(&ena, &Data::Boolean(false)).unwrap();
    model
        .rebind_log_controls(&[(name, "LD0/LLN0$events", "")])
        .unwrap();
    assert_eq!(model.logs[0].journal, None);
    assert_eq!(model.journals[0].store.entries().len(), 1);
    assert_eq!(
        model.read_local(&ena),
        AccessResult::Success(Data::Boolean(false))
    );
    assert!(
        model
            .remove_journals(&["History/LLN0$events"], false)
            .is_err()
    );
    model
        .remove_journals(&["History/LLN0$events"], true)
        .unwrap();
    assert!(model.journals.is_empty());
    model.poll_logs(2).unwrap();
    model.remove_log_controls(&[name]).unwrap();
    assert!(model.logs.is_empty());
}
#[test]
fn existing_empty_cross_domain_journal_is_reused_but_history_and_ownership_are_preserved() {
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$events".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    model
        .add_journal(
            "History/LLN0$events".into(),
            "History/LLN0$events".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    model
        .add_log_control(
            b"LD0",
            b"LLN0$LG$first",
            "LD0/LLN0$events",
            "History/LLN0$events",
            0,
            0x40,
        )
        .unwrap();
    assert_eq!(model.journals.len(), 1);
    assert_eq!(model.logs[0].journal, Some(0));
    model
        .add_log_control(
            b"LD0",
            b"LLN0$LG$second",
            "LD0/LLN0$events",
            "History/LLN0$events",
            0,
            0x40,
        )
        .unwrap();
    assert_eq!(model.logs.len(), 2);
    assert_eq!(model.journals.len(), 1);
    model
        .add_journal(
            "History/LLN0$occupied".into(),
            "History/LLN0$occupied".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    model
        .append_journal(
            "History/LLN0$occupied",
            1_694_498_816_000,
            1,
            &Data::Boolean(false),
        )
        .unwrap();
    assert!(
        model
            .add_log_control(
                b"LD0",
                b"LLN0$LG$third",
                "LD0/LLN0$events",
                "History/LLN0$occupied",
                0,
                0x40
            )
            .is_err()
    );
    assert_eq!(model.journals[1].store.entries().len(), 1);
    assert!(!model.journals[1].tagged);
}
#[test]
fn failed_declaration_admission_does_not_consume_existing_journal() {
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$events".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    model
        .add_journal(
            "History/LLN0$events".into(),
            "History/LLN0$events".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    let mut bytes = Vec::new();
    encode_data(&Data::Boolean(false), &mut bytes).unwrap();
    model
        .add_variable(
            FixedVariable {
                domain: b"LD0".to_vec(),
                item: b"LLN0$LG$conflict$LogEna".to_vec(),
                encoded_value: bytes,
            },
            openiec61850_mms::variable_access::type_description::TypeDescription::Boolean,
        )
        .unwrap();
    let before = model.variables.clone();
    assert!(
        model
            .add_log_control(
                b"LD0",
                b"LLN0$LG$conflict",
                "LD0/LLN0$events",
                "History/LLN0$events",
                0,
                0x40
            )
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(model.journals.len(), 1);
    assert!(!model.journals[0].tagged);
    assert!(model.logs.is_empty());
}

fn shared() -> FixedMmsModel {
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    for (set, member, item) in [
        (
            "LD0/LLN0$public",
            "LD0/MMXU1$ST$Obj$Public",
            &b"LLN0$LG$public"[..],
        ),
        (
            "LD0/LLN0$secret",
            "LD0/MMXU1$ST$Obj$Secret",
            &b"LLN0$LG$secret"[..],
        ),
    ] {
        model
            .data_sets
            .define_static(set.into(), vec![member.into()])
            .unwrap();
        model
            .add_log_control(b"LD0", item, set, "History/LLN0$events", 0, 0x40)
            .unwrap();
    }
    model
}
fn enable(model: &mut FixedMmsModel, index: usize) {
    let field = model.logs[index].fields[0];
    model.variables[field].encoded_value = vec![0x83, 1, 0xff];
}
fn metadata(model: &FixedMmsModel, index: usize) -> Vec<Vec<u8>> {
    model.logs[index].fields[3..7]
        .iter()
        .map(|field| model.variables[*field].encoded_value.clone())
        .collect()
}
#[test]
fn shared_producers_keep_disabled_observer_metadata_in_sync_and_seed_late_bindings() {
    let mut model = shared();
    enable(&mut model, 0);
    let public = VariableSpecification {
        name: name(b"MMXU1$ST$Obj$Public"),
        alternate_access: None,
    };
    model.update_local(&public, &Data::Boolean(true)).unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 1);
    assert_eq!(metadata(&model, 0), metadata(&model, 1));
    enable(&mut model, 1);
    model
        .update_local(
            &VariableSpecification {
                name: name(b"MMXU1$ST$Obj$Secret"),
                alternate_access: None,
            },
            &Data::Unsigned(9),
        )
        .unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 2);
    assert_eq!(metadata(&model, 0), metadata(&model, 1));
    model
        .add_log_control(
            b"LD1",
            b"LLN0$LG$late",
            "LD0/LLN0$public",
            "History/LLN0$events",
            0,
            0x40,
        )
        .unwrap();
    assert_eq!(metadata(&model, 0), metadata(&model, 2));
    assert_eq!(model.journals.len(), 1);
}
#[test]
fn application_append_to_tagged_journal_keeps_wire_envelope_and_shared_metadata() {
    let mut model = shared();
    model
        .append_journal(
            "History/LLN0$events",
            1_694_498_816_000,
            16,
            &Data::Unsigned(42),
        )
        .unwrap();
    let entry = model.journals[0].store.entries().next().unwrap();
    assert_eq!(
        decode_data(&entry.encoded_data).unwrap(),
        Data::Structure(vec![
            Data::VisibleString(b"History/LLN0$events"),
            Data::Unsigned(42)
        ])
    );
    assert_eq!(metadata(&model, 0), metadata(&model, 1));
}
#[test]
fn late_shared_producer_failure_rolls_back_store_metadata_baselines_and_process_values() {
    let mut model = shared();
    model.journals[0].store = LogStore::new(LogLimits {
        max_entries: 16,
        max_entry_octets: 32,
        max_total_octets: 64,
        max_query_entries: 16,
    })
    .unwrap();
    enable(&mut model, 0);
    enable(&mut model, 1);
    let before = model.variables.clone();
    let baselines: Vec<_> = model.logs.iter().map(|log| log.values.clone()).collect();
    let public = VariableSpecification {
        name: name(b"MMXU1$ST$Obj$Public"),
        alternate_access: None,
    };
    let secret = VariableSpecification {
        name: name(b"MMXU1$ST$Obj$Secret"),
        alternate_access: None,
    };
    // The Boolean entry fits, while the full-width Unsigned entry exceeds this store.
    assert!(
        model
            .update_batch(&[
                (public, Data::Boolean(true)),
                (secret, Data::Unsigned(u64::from(u32::MAX)))
            ])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(model.journals[0].store.entries().len(), 0);
    assert_eq!(
        model
            .logs
            .iter()
            .map(|log| log.values.clone())
            .collect::<Vec<_>>(),
        baselines
    );
}

#[test]
fn explicit_shared_poll_rolls_back_logging_state_and_retry_appends_once() {
    let mut model = shared();
    model.journals[0].store = LogStore::new(LogLimits {
        max_entries: 16,
        max_entry_octets: 32,
        max_total_octets: 64,
        max_query_entries: 16,
    })
    .unwrap();
    enable(&mut model, 0);
    enable(&mut model, 1);
    for (item, value) in [
        (&b"MMXU1$ST$Obj$Public"[..], Data::Boolean(true)),
        (
            &b"MMXU1$ST$Obj$Secret"[..],
            Data::Unsigned(u64::from(u32::MAX)),
        ),
    ] {
        let index = model.position(name(item)).unwrap();
        let mut bytes = Vec::new();
        encode_data(&value, &mut bytes).unwrap();
        model.variables[index].encoded_value = bytes;
    }
    let before = model.variables.clone();
    let baselines: Vec<_> = model.logs.iter().map(|log| log.values.clone()).collect();
    assert!(model.poll_logs(1).is_err());
    assert_eq!(model.variables, before);
    assert_eq!(model.journals[0].store.entries().len(), 0);
    assert_eq!(
        model
            .logs
            .iter()
            .map(|log| log.values.clone())
            .collect::<Vec<_>>(),
        baselines
    );
    let field = model.logs[1].fields[0];
    model.variables[field].encoded_value = vec![0x83, 1, 0];
    model.poll_logs(2).unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 1);
    assert_eq!(metadata(&model, 0), metadata(&model, 1));
    model.poll_logs(3).unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 1);
}

#[test]
fn remote_lcb_write_leaves_other_integrity_polls_pending() {
    let mut model = shared();
    let owner = AssociationId(1);
    let spec = |item: &'static [u8]| VariableSpecification {
        name: name(item),
        alternate_access: None,
    };
    for (item, value) in [
        (b"LLN0$LG$public$IntgPd".as_slice(), Data::Unsigned(100)),
        (
            b"LLN0$LG$public$TrgOps".as_slice(),
            Data::BitString(openiec61850_mms::BitString {
                unused_bits: 2,
                bytes: &[0x08],
            }),
        ),
        (b"LLN0$LG$public$LogEna".as_slice(), Data::Boolean(true)),
    ] {
        assert_eq!(
            model.write_remote(&spec(item), &value, owner).unwrap(),
            WriteResult::Success
        );
    }
    model.set_time(100);
    model.set_utc_time([0; 8]);
    assert!(model.poll_logs(100).is_err());
    let other = spec(b"LLN0$LG$secret$LogEna");
    assert_eq!(
        model
            .write_remote(&other, &Data::Boolean(true), owner)
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(model.logs[0].deadline, Some(100));
    assert_eq!(model.journals[0].store.entries().len(), 0);
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model.poll_logs(100).unwrap();
    model.poll_logs(100).unwrap();
    assert_eq!(model.logs[0].deadline, Some(200));
    assert_eq!(model.journals[0].store.entries().len(), 1);
}

#[test]
fn shared_integrity_retry_uses_monotonic_model_time_and_commits_once() {
    let mut model = shared();
    let triggers = Data::BitString(openiec61850_mms::BitString {
        unused_bits: 2,
        bytes: &[0x08],
    });
    for base in ["LLN0$LG$public", "LLN0$LG$secret"] {
        for (field, value) in [
            ("IntgPd", Data::Unsigned(100)),
            ("TrgOps", triggers.clone()),
            ("LogEna", Data::Boolean(true)),
        ] {
            let item = format!("{base}${field}");
            let spec = VariableSpecification {
                name: name(item.as_bytes()),
                alternate_access: None,
            };
            assert_eq!(
                model.update_local(&spec, &value).unwrap(),
                WriteResult::Success
            );
        }
    }
    assert!(model.logs.iter().all(|log| log.deadline == Some(100)));
    model.journals[0].store = LogStore::new(LogLimits {
        max_entries: 16,
        max_entry_octets: 32,
        max_total_octets: 64,
        max_query_entries: 16,
    })
    .unwrap();
    let previous = metadata(&model, 0);
    model.set_time(100);
    // A stale caller tick cannot postpone the due poll. The second producer's
    // record exceeds quota, so the first producer must roll back too.
    assert!(model.poll_logs(99).is_err());
    assert_eq!(model.journals[0].store.entries().len(), 0);
    assert_eq!(metadata(&model, 0), previous);
    assert_eq!(metadata(&model, 1), previous);
    assert!(model.logs.iter().all(|log| log.deadline == Some(100)));

    model.journals[0].store = LogStore::new(LogLimits::default()).unwrap();
    model.poll_logs(99).unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 2);
    assert_eq!(metadata(&model, 0), metadata(&model, 1));
    assert!(model.logs.iter().all(|log| log.deadline == Some(200)));
    model.poll_logs(100).unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 2);
}

#[test]
fn log_removal_preserves_shared_history_remaps_survivor_and_allows_late_reattachment() {
    let mut model = shared();
    model
        .append_journal(
            "History/LLN0$events",
            1_694_498_816_000,
            1,
            &Data::Boolean(false),
        )
        .unwrap();
    let history: Vec<_> = model.journals[0]
        .store
        .entries()
        .map(|entry| entry.encoded_data.clone())
        .collect();
    let previous_metadata = metadata(&model, 1);
    let before = model.variables.len();
    model
        .remove_log_controls(&[name(b"LLN0$LG$public")])
        .unwrap();
    assert_eq!(model.logs.len(), 1);
    assert_eq!(model.variables.len(), before - 9);
    assert_eq!(metadata(&model, 0), previous_metadata);
    assert_eq!(
        model.journals[0]
            .store
            .entries()
            .map(|entry| entry.encoded_data.clone())
            .collect::<Vec<_>>(),
        history
    );
    enable(&mut model, 0);
    model
        .update_local(
            &VariableSpecification {
                name: name(b"MMXU1$ST$Obj$Secret"),
                alternate_access: None,
            },
            &Data::Unsigned(17),
        )
        .unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 2);
    assert!(
        model
            .remove_log_controls(&[name(b"LLN0$LG$secret")])
            .is_err()
    );
    let enabled = model.logs[0].fields[0];
    model.variables[enabled].encoded_value = vec![0x83, 1, 0];
    let history: Vec<_> = model.journals[0]
        .store
        .entries()
        .map(|entry| entry.encoded_data.clone())
        .collect();
    let last_metadata = metadata(&model, 0);
    model
        .remove_log_controls(&[name(b"LLN0$LG$secret")])
        .unwrap();
    assert!(model.logs.is_empty());
    assert_eq!(model.journals.len(), 1);
    assert!(model.journals[0].tagged && model.journals[0].log_control_owned);
    model
        .add_log_control(
            b"LD0",
            b"LLN0$LG$secret",
            "LD0/LLN0$secret",
            "History/LLN0$events",
            0,
            0x40,
        )
        .unwrap();
    assert_eq!(metadata(&model, 0), last_metadata);
    assert_eq!(
        model.journals[0]
            .store
            .entries()
            .map(|entry| entry.encoded_data.clone())
            .collect::<Vec<_>>(),
        history
    );
}
#[test]
fn log_removal_preflights_whole_batch_and_metadata_dependencies() {
    let mut model = shared();
    let before = model.variables.clone();
    for targets in [
        vec![name(b"LLN0$LG$public"), name(b"LLN0$LG$missing")],
        vec![name(b"LLN0$LG$public"), name(b"LLN0$LG$public")],
    ] {
        assert!(model.remove_log_controls(&targets).is_err());
        assert_eq!(model.variables, before);
        assert_eq!(model.logs.len(), 2);
    }
    enable(&mut model, 1);
    let before = model.variables.clone();
    assert!(
        model
            .remove_log_controls(&[name(b"LLN0$LG$public"), name(b"LLN0$LG$secret")])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(model.logs.len(), 2);
    model
        .data_sets
        .define_dynamic(
            AssociationId(91),
            "$AA/meta".into(),
            vec!["LD0/LLN0$LG$public$LogEna".into()],
        )
        .unwrap();
    assert!(
        model
            .remove_log_controls(&[name(b"LLN0$LG$public")])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(model.logs.len(), 2);
}
#[test]
fn external_tagged_history_cannot_gain_runtime_journal_provenance() {
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$set".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    model
        .add_journal(
            "History/LLN0$external".into(),
            "History/LLN0$external".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    model.journals[0].tagged = true;
    assert!(
        model
            .add_log_control(
                b"LD0",
                b"LLN0$LG$new",
                "LD0/LLN0$set",
                "History/LLN0$external",
                0,
                0x40
            )
            .is_err()
    );
    assert!(!model.journals[0].log_control_owned);
    assert!(model.logs.is_empty());
}

#[test]
fn journal_removal_remaps_surviving_producer_and_requires_explicit_history_discard() {
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model
        .add_journal(
            "History/LLN0$unused".into(),
            "History/LLN0$unused".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$events".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    model
        .add_log_control(
            b"LD0",
            b"LLN0$LG$producer",
            "LD0/LLN0$events",
            "History/LLN0$events",
            0,
            0x40,
        )
        .unwrap();
    assert_eq!(model.logs[0].journal, Some(1));
    assert!(
        model
            .remove_journals(&["History/LLN0$events"], true)
            .is_err()
    );
    model
        .remove_journals(&["History/LLN0$unused"], false)
        .unwrap();
    assert_eq!(model.logs[0].journal, Some(0));
    enable(&mut model, 0);
    model
        .update_local(
            &VariableSpecification {
                name: name(b"MMXU1$ST$Obj$Public"),
                alternate_access: None,
            },
            &Data::Boolean(true),
        )
        .unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 1);
    let enabled = model.logs[0].fields[0];
    model.variables[enabled].encoded_value = vec![0x83, 1, 0];
    model
        .remove_log_controls(&[name(b"LLN0$LG$producer")])
        .unwrap();
    let history: Vec<_> = model.journals[0]
        .store
        .entries()
        .map(|entry| entry.encoded_data.clone())
        .collect();
    assert!(
        model
            .remove_journals(&["History/LLN0$events"], false)
            .is_err()
    );
    assert_eq!(
        model.journals[0]
            .store
            .entries()
            .map(|entry| entry.encoded_data.clone())
            .collect::<Vec<_>>(),
        history
    );
    model
        .remove_journals(&["History/LLN0$events"], true)
        .unwrap();
    assert!(model.journals.is_empty());
    assert!(model.logs.is_empty());
    model
        .remove_data_sets(&[(crate::data_set::DataSetScope::Static, "LD0/LLN0$events")])
        .unwrap();
    model
        .remove_variables(&[name(b"MMXU1$ST$Obj$Public")])
        .unwrap();
}
#[test]
fn journal_removal_admits_entire_batch_before_deleting_empty_or_populated_stores() {
    let mut model = aggregate_model();
    for reference in ["History/LLN0$empty", "History/LLN0$populated"] {
        model
            .add_journal(
                reference.into(),
                reference.into(),
                LogStore::new(LogLimits::default()).unwrap(),
                JournalLimits::default(),
            )
            .unwrap();
    }
    model
        .append_journal(
            "History/LLN0$populated",
            1_694_498_816_000,
            1,
            &Data::Boolean(false),
        )
        .unwrap();
    for names in [
        vec!["History/LLN0$empty", "History/LLN0$missing"],
        vec!["History/LLN0$empty", "History/LLN0$empty"],
    ] {
        assert!(model.remove_journals(&names, true).is_err());
        assert_eq!(model.journals.len(), 2);
        assert_eq!(model.journals[1].store.entries().len(), 1);
    }
    assert!(
        model
            .remove_journals(&["History/LLN0$empty", "History/LLN0$populated"], false)
            .is_err()
    );
    assert_eq!(model.journals.len(), 2);
    assert_eq!(model.journals[1].store.entries().len(), 1);
    model
        .remove_journals(&["History/LLN0$populated", "History/LLN0$empty"], true)
        .unwrap();
    assert!(model.journals.is_empty());
}

fn rebind_model() -> FixedMmsModel {
    let mut model = aggregate_model();
    for (set, member) in [
        ("LD0/LLN0$a", "LD0/MMXU1$ST$Obj$Public"),
        ("LD0/LLN0$b", "LD0/MMXU1$ST$Obj$Secret"),
    ] {
        model
            .data_sets
            .define_static(set.into(), vec![member.into()])
            .unwrap();
    }
    for (item, set, journal) in [
        (&b"LLN0$LG$a"[..], "LD0/LLN0$a", "History/LLN0$a"),
        (&b"LLN0$LG$b"[..], "LD0/LLN0$b", "History/LLN0$b"),
    ] {
        model
            .add_log_control(b"LD0", item, set, journal, 100, 0x40)
            .unwrap();
    }
    model
}
fn lg_name(item: &[u8]) -> ObjectName<'_> {
    ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: item,
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the full lifecycle with the same retained state"
)]
fn data_set_identity_move_commits_report_and_log_together() {
    use crate::data_set::DataSetScope;
    use crate::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};

    let mut model = rebind_model();
    let source = "LD0/LLN0$a";
    let destination = "LD1/LLN0$moved";
    model
        .add_log_control(
            b"LD0",
            b"LLN0$LG$shared",
            source,
            "History/LLN0$a",
            100,
            0x40,
        )
        .unwrap();
    model
        .add_report_control(
            b"LD0",
            b"LLN0$RP$r",
            ReportConfig {
                report_id: "migration".into(),
                data_set: source.into(),
                class: ReportClass::Unbuffered,
                configuration_revision: 7,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    model.journals[0]
        .store
        .append(1_700_000_000_000, 64, &[0x83, 1, 0])
        .unwrap();
    let history: Vec<_> = model.journals[0].store.entries().cloned().collect();
    let fields = model.logs[0].fields;
    let shared_fields = model.logs[2].fields;
    let rows = [(DataSetScope::Static, source, destination)];
    // A late veto by the second affected producer rolls back the report and first log.
    model.variables[shared_fields[0]].encoded_value = vec![0x83, 1, 0xff];
    assert!(matches!(
        model.rename_data_sets_with_observers(&rows, false),
        Err(FixedModelError::AccessDenied)
    ));
    assert!(model.data_sets.static_definition(destination).is_none());
    assert_eq!(model.reports[0].static_seed().configuration_revision, 7);
    assert_eq!(model.logs[0].set.as_ref().unwrap().reference, source);
    assert_eq!(model.logs[2].set.as_ref().unwrap().reference, source);

    model.variables[shared_fields[0]].encoded_value = vec![0x83, 1, 0];
    model.rename_data_sets_with_observers(&rows, false).unwrap();
    let set = model.data_sets.static_definition(destination).unwrap();
    assert!(model.data_sets.static_definition(source).is_none());
    assert_eq!(model.reports[0].bound_data_set(), set);
    assert_eq!(model.reports[0].static_seed().configuration_revision, 8);
    assert_eq!(model.logs[0].set.as_ref(), Some(set));
    assert_eq!(model.logs[0].journal, Some(0));
    assert_eq!(model.logs[2].set.as_ref(), Some(set));
    assert_eq!(model.logs[2].journal, Some(0));
    assert_eq!(
        model.journals[0]
            .store
            .entries()
            .cloned()
            .collect::<Vec<_>>(),
        history
    );
    assert_eq!(
        decode_data(&model.variables[fields[2]].encoded_value).unwrap(),
        Data::VisibleString(destination.as_bytes())
    );

    let other = "LD0/LLN0$b";
    let moved_members = set.members.clone();
    let other_members = model
        .data_sets
        .static_definition(other)
        .unwrap()
        .members
        .clone();
    model
        .rename_data_sets_with_observers(
            &[
                (DataSetScope::Static, destination, other),
                (DataSetScope::Static, other, destination),
            ],
            false,
        )
        .unwrap();
    let moved = model.data_sets.static_definition(other).unwrap();
    let swapped = model.data_sets.static_definition(destination).unwrap();
    assert_eq!(moved.members, moved_members);
    assert_eq!(swapped.members, other_members);
    assert_eq!(model.reports[0].bound_data_set(), moved);
    assert_eq!(model.reports[0].static_seed().configuration_revision, 9);
    assert_eq!(model.logs[0].set.as_ref(), Some(moved));
    assert_eq!(model.logs[1].set.as_ref(), Some(swapped));
    assert_eq!(model.logs[2].set.as_ref(), Some(moved));
    assert_eq!(model.logs[0].journal, Some(0));
    assert_eq!(model.logs[1].journal, Some(1));
    assert_eq!(
        model.journals[0]
            .store
            .entries()
            .cloned()
            .collect::<Vec<_>>(),
        history
    );
}

#[test]
fn disabled_log_rebind_swaps_sources_and_journals_preserving_history_and_reseeding_baselines() {
    let mut model = rebind_model();
    for (index, journal) in model.journals.iter_mut().enumerate() {
        journal
            .store
            .append(
                1_700_000_000_000,
                64,
                &[0x83, 1, u8::try_from(index).unwrap()],
            )
            .unwrap();
    }
    let histories: Vec<_> = model
        .journals
        .iter()
        .map(|entry| entry.store.entries().cloned().collect::<Vec<_>>())
        .collect();
    let fields = model.logs.iter().map(|log| log.fields).collect::<Vec<_>>();
    model.logs[0].deadline = Some(999);
    model
        .rebind_log_controls(&[
            (lg_name(b"LLN0$LG$a"), "LD0/LLN0$b", "History/LLN0$b"),
            (lg_name(b"LLN0$LG$b"), "LD0/LLN0$a", "History/LLN0$a"),
        ])
        .unwrap();
    assert_eq!(model.logs[0].journal, Some(1));
    assert_eq!(model.logs[1].journal, Some(0));
    assert_eq!(model.logs[0].set.as_ref().unwrap().reference, "LD0/LLN0$b");
    assert_eq!(
        model.logs[0].values,
        model
            .log_snapshot(model.logs[0].set.as_ref().unwrap())
            .unwrap()
    );
    assert!(model.logs.iter().all(|log| log.deadline.is_none()));
    assert_eq!(
        model.logs.iter().map(|log| log.fields).collect::<Vec<_>>(),
        fields
    );
    assert_eq!(
        model
            .journals
            .iter()
            .map(|entry| entry.store.entries().cloned().collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        histories
    );
    assert_eq!(
        decode_data(&model.variables[fields[0][1]].encoded_value).unwrap(),
        Data::VisibleString(b"History/LLN0$b")
    );
    assert_eq!(
        decode_data(&model.variables[fields[0][2]].encoded_value).unwrap(),
        Data::VisibleString(b"LD0/LLN0$b")
    );
}
#[test]
fn log_rebind_late_failures_preserve_baselines_metadata_and_journal_provenance() {
    let mut model = rebind_model();
    model
        .add_journal(
            "History/LLN0$new".into(),
            "History/LLN0$new".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    model.logs[0].deadline = Some(777);
    let original: Vec<_> = model
        .variables
        .iter()
        .map(|field| field.encoded_value.clone())
        .collect();
    for bindings in [
        vec![
            (lg_name(b"LLN0$LG$a"), "LD0/LLN0$b", "History/LLN0$new"),
            (lg_name(b"LLN0$LG$b"), "LD0/LLN0$missing", "History/LLN0$a"),
        ],
        vec![
            (lg_name(b"LLN0$LG$a"), "LD0/LLN0$b", "History/LLN0$new"),
            (lg_name(b"LLN0$LG$a"), "LD0/LLN0$a", "History/LLN0$a"),
        ],
    ] {
        assert!(model.rebind_log_controls(&bindings).is_err());
        assert_eq!(
            model
                .variables
                .iter()
                .map(|field| field.encoded_value.clone())
                .collect::<Vec<_>>(),
            original
        );
        assert_eq!(model.logs[0].deadline, Some(777));
        assert!(!model.journals[2].tagged);
        assert!(!model.journals[2].log_control_owned);
        assert_eq!(model.logs[0].journal, Some(0));
    }
    model.variables[model.logs[1].fields[0]].encoded_value = vec![0x83, 1, 1];
    assert!(
        model
            .rebind_log_controls(&[
                (lg_name(b"LLN0$LG$a"), "LD0/LLN0$b", "History/LLN0$new"),
                (lg_name(b"LLN0$LG$b"), "LD0/LLN0$a", "History/LLN0$a")
            ])
            .is_err()
    );
    assert!(!model.journals[2].log_control_owned);
    model.variables[model.logs[1].fields[0]].encoded_value = vec![0x83, 1, 0];
    model
        .data_sets
        .define_static(
            "LD0/LLN0$metadata".into(),
            vec!["LD0/LLN0$LG$a$DatSet".into()],
        )
        .unwrap();
    assert!(
        model
            .rebind_log_controls(&[(lg_name(b"LLN0$LG$a"), "LD0/LLN0$b", "History/LLN0$new")])
            .is_err()
    );
    model
        .remove_data_sets(&[(crate::data_set::DataSetScope::Static, "LD0/LLN0$metadata")])
        .unwrap();
    model
        .rebind_log_controls(&[(lg_name(b"LLN0$LG$a"), "LD0/LLN0$b", "History/LLN0$new")])
        .unwrap();
    assert!(model.journals[2].log_control_owned && model.journals[2].tagged);
}

#[test]
fn journal_rename_swaps_keys_and_updates_all_producers_without_rewriting_history() {
    let mut model = rebind_model();
    model
        .add_log_control(
            b"LD0",
            b"LLN0$LG$shared",
            "LD0/LLN0$a",
            "History/LLN0$a",
            0,
            0x40,
        )
        .unwrap();
    for reference in ["History/LLN0$a", "History/LLN0$b"] {
        model
            .append_journal(reference, 1_700_000_000_000, 64, &Data::Boolean(true))
            .unwrap();
    }
    let histories: Vec<_> = model
        .journals
        .iter()
        .map(|entry| entry.store.entries().cloned().collect::<Vec<_>>())
        .collect();
    let values: Vec<_> = model.logs.iter().map(|log| log.values.clone()).collect();
    let fields: Vec<_> = model.logs.iter().map(|log| log.fields).collect();
    model.logs[0].deadline = Some(999);
    model
        .rename_journals(&[
            ("History/LLN0$a", "History/LLN0$b"),
            ("History/LLN0$b", "History/LLN0$a"),
        ])
        .unwrap();
    assert_eq!(model.journals[0].reference, "History/LLN0$b");
    assert_eq!(model.journals[0].variable, "History/LLN0$b");
    assert_eq!(model.journals[1].reference, "History/LLN0$a");
    assert_eq!(model.logs[0].journal, Some(0));
    assert_eq!(model.logs[2].journal, Some(0));
    assert_eq!(model.logs[0].deadline, Some(999));
    assert_eq!(
        model
            .logs
            .iter()
            .map(|log| log.values.clone())
            .collect::<Vec<_>>(),
        values
    );
    assert_eq!(
        model.logs.iter().map(|log| log.fields).collect::<Vec<_>>(),
        fields
    );
    assert_eq!(
        model
            .journals
            .iter()
            .map(|entry| entry.store.entries().cloned().collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        histories
    );
    for index in [0, 2] {
        assert_eq!(
            decode_data(&model.variables[fields[index][1]].encoded_value).unwrap(),
            Data::VisibleString(b"History/LLN0$b")
        );
    }
    model
        .append_journal(
            "History/LLN0$b",
            1_700_000_000_001,
            64,
            &Data::Boolean(false),
        )
        .unwrap();
    assert_eq!(model.journals[0].store.entries().len(), 2);
    assert!(
        model
            .append_journal(
                "History/LLN0$missing",
                1_700_000_000_002,
                64,
                &Data::Boolean(false)
            )
            .is_err()
    );
}
#[test]
fn journal_rename_rejects_collisions_enabled_producers_and_dependencies_atomically() {
    let mut model = rebind_model();
    let original: Vec<_> = model
        .variables
        .iter()
        .map(|field| field.encoded_value.clone())
        .collect();
    for rows in [
        vec![("History/LLN0$a", "History/LLN0$b")],
        vec![
            ("History/LLN0$a", "History/LLN0$new"),
            ("History/LLN0$missing", "History/LLN0$other"),
        ],
        vec![
            ("History/LLN0$a", "History/LLN0$new"),
            ("History/LLN0$a", "History/LLN0$other"),
        ],
        vec![
            ("History/LLN0$a", "History/LLN0$new"),
            ("History/LLN0$b", "History/LLN0$new"),
        ],
        vec![
            ("History/LLN0$a", "History/LLN0$new"),
            ("History/LLN0$b", "$AA/"),
        ],
    ] {
        assert!(model.rename_journals(&rows).is_err());
        assert_eq!(model.journals[0].reference, "History/LLN0$a");
        assert_eq!(model.journals[0].variable, "History/LLN0$a");
        assert_eq!(
            model
                .variables
                .iter()
                .map(|field| field.encoded_value.clone())
                .collect::<Vec<_>>(),
            original
        );
    }
    model.variables[model.logs[1].fields[0]].encoded_value = vec![0x83, 1, 1];
    assert!(
        model
            .rename_journals(&[
                ("History/LLN0$a", "History/LLN0$new"),
                ("History/LLN0$b", "History/LLN0$other")
            ])
            .is_err()
    );
    assert_eq!(model.journals[0].reference, "History/LLN0$a");
    model.variables[model.logs[1].fields[0]].encoded_value = vec![0x83, 1, 0];
    model
        .data_sets
        .define_static(
            "LD0/LLN0$metadata".into(),
            vec!["LD0/LLN0$LG$b$LogRef".into()],
        )
        .unwrap();
    assert!(
        model
            .rename_journals(&[
                ("History/LLN0$a", "History/LLN0$new"),
                ("History/LLN0$b", "History/LLN0$other")
            ])
            .is_err()
    );
    assert_eq!(model.journals[0].reference, "History/LLN0$a");
}
#[test]
fn application_journal_rename_keeps_application_tag_and_history() {
    let mut model = aggregate_model();
    model
        .add_journal(
            "History/LLN0$app".into(),
            "LD0/MMXU1$ST$Obj$Public".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    model
        .append_journal(
            "History/LLN0$app",
            1_700_000_000_000,
            64,
            &Data::Boolean(true),
        )
        .unwrap();
    let before = model.journals[0]
        .store
        .entries()
        .cloned()
        .collect::<Vec<_>>();
    model
        .rename_journals(&[("History/LLN0$app", "History/LLN0$new")])
        .unwrap();
    assert_eq!(model.journals[0].variable, "LD0/MMXU1$ST$Obj$Public");
    assert_eq!(
        model.journals[0]
            .store
            .entries()
            .cloned()
            .collect::<Vec<_>>(),
        before
    );
    assert!(!model.journals[0].log_control_owned);
}

#[test]
fn log_control_name_swap_preserves_indexes_history_policies_and_runtime_baselines() {
    let mut model = rebind_model();
    let fields: Vec<_> = model.logs.iter().map(|log| log.fields).collect();
    let bytes: Vec<_> = model
        .variables
        .iter()
        .map(|field| field.encoded_value.clone())
        .collect();
    model
        .set_remote_writable(lg_name(b"LLN0$LG$a$TrgOps"), false)
        .unwrap();
    let writable = model.remote_writable.clone();
    model.logs[0].deadline = Some(111);
    model
        .append_journal(
            "History/LLN0$a",
            1_700_000_000_000,
            64,
            &Data::Boolean(true),
        )
        .unwrap();
    let history = model.journals[0]
        .store
        .entries()
        .cloned()
        .collect::<Vec<_>>();
    model
        .rename_log_controls(&[
            (lg_name(b"LLN0$LG$a"), lg_name(b"LLN0$LG$b")),
            (lg_name(b"LLN0$LG$b"), lg_name(b"LLN0$LG$a")),
        ])
        .unwrap();
    assert_eq!(
        model.logs.iter().map(|log| log.fields).collect::<Vec<_>>(),
        fields
    );
    assert_eq!(model.remote_writable, writable);
    assert_eq!(model.logs[0].deadline, Some(111));
    assert_eq!(model.variables[fields[0][0]].item, b"LLN0$LG$b$LogEna");
    assert_eq!(model.variables[fields[1][0]].item, b"LLN0$LG$a$LogEna");
    assert_eq!(model.logs[0].set.as_ref().unwrap().reference, "LD0/LLN0$a");
    assert_eq!(
        model.journals[0]
            .store
            .entries()
            .cloned()
            .collect::<Vec<_>>(),
        history
    );
    // Process declarations and non-entry metadata retain their encoded values.
    assert_eq!(
        &model.variables[..4]
            .iter()
            .map(|field| field.encoded_value.clone())
            .collect::<Vec<_>>(),
        &bytes[..4]
    );
}
#[test]
fn log_control_rename_rejects_final_collision_enabled_target_and_metadata_dependencies() {
    let mut model = rebind_model();
    for rows in [
        vec![(lg_name(b"LLN0$LG$a"), lg_name(b"LLN0$LG$b"))],
        vec![
            (lg_name(b"LLN0$LG$a"), lg_name(b"LLN0$LG$new")),
            (lg_name(b"LLN0$LG$missing"), lg_name(b"LLN0$LG$other")),
        ],
        vec![(lg_name(b"LLN0$LG$a"), lg_name(b"LLN0$ST$new"))],
    ] {
        assert!(model.rename_log_controls(&rows).is_err());
        assert_eq!(
            model.variables[model.logs[0].fields[0]].item,
            b"LLN0$LG$a$LogEna"
        );
    }
    model.variables[model.logs[1].fields[0]].encoded_value = vec![0x83, 1, 1];
    assert!(
        model
            .rename_log_controls(&[
                (lg_name(b"LLN0$LG$a"), lg_name(b"LLN0$LG$new")),
                (lg_name(b"LLN0$LG$b"), lg_name(b"LLN0$LG$other"))
            ])
            .is_err()
    );
    assert_eq!(
        model.variables[model.logs[0].fields[0]].item,
        b"LLN0$LG$a$LogEna"
    );
    model.variables[model.logs[1].fields[0]].encoded_value = vec![0x83, 1, 0];
    model
        .data_sets
        .define_static(
            "LD0/LLN0$metadata".into(),
            vec!["LD0/LLN0$LG$a$LogRef".into()],
        )
        .unwrap();
    assert!(
        model
            .rename_log_controls(&[(lg_name(b"LLN0$LG$a"), lg_name(b"LLN0$LG$new"))])
            .is_err()
    );
}
