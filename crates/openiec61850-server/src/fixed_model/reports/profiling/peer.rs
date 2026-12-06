//! Original owned IED host; the comparison consumer is an independent child process.
use crate::authorization::{AuthorizationDecision, AuthorizationPolicy, AuthorizationRequest};
use crate::fixed_server::{FixedServerApplication, FixedServerLimits, ServerIdentity};
use openiec61850_mms::{
    BitString,
    runner::{MmsRunner, MmsRunnerError},
    server::ServerPolicy,
    stack::MmsStackConfig,
};
use openiec61850_platform::{
    AdmissionLimits, ByteStream, MonotonicClock, NeverCancel, OperationContext, PeerMetadata,
    SystemMonotonicClock,
};
use std::{
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Application;
impl AuthorizationPolicy for Application {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        use crate::authorization::{AuthorizationDenyReason, AuthorizedService};
        if request.service == AuthorizedService::LogRead
            && matches!(
                request.object_reference,
                "ILD0/LLN0$private" | "restrictedSample"
            )
        {
            return AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny);
        }
        AuthorizationDecision::Permit
    }
}
impl<S: ByteStream> FixedServerApplication<S> for Application {
    fn responder(&mut self, _: PeerMetadata) -> Result<MmsRunner, MmsRunnerError<S::Error>> {
        MmsStackConfig::default().responder(
            1,
            ServerPolicy {
                max_confirmed_pdu_size: 4096,
                local_detail_called: None,
                max_outstanding_calling: 2,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: BitString {
                    unused_bits: 5,
                    bytes: &[0xf0, 0],
                },
                services_supported: crate::services::ServerServices::fixed_model(false)
                    .bit_string(),
            },
        )
    }
    fn authenticate(&mut self, _: &S) -> Option<ServerIdentity> {
        Some(ServerIdentity::anonymous())
    }
}
struct Process(Option<Child>);
impl Drop for Process {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
mod budget;
mod load;
mod pressure;

#[test]
#[ignore = "Independent pinned upstream client; run run-owned-report-peer-test.py --wire-pdu"]
fn pinned_upstream_owned_report_resegmentation() {
    segmented_history(false, false);
}

#[test]
#[ignore = "Independent pinned upstream client; run run-owned-report-peer-test.py --wire-pdu"]
fn pinned_upstream_owned_segment_disconnect() {
    segmented_history(true, false);
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn segmented_history(interrupt: bool, independent: bool) {
    use super::{A, AssociationId, Data, InclusionReason};
    use crate::fixed_model::{FixedMmsModel, FixedModelLimits, FixedVariable};
    let peer = std::env::var_os(if independent {
        "OPENIEC61850_INDEPENDENT_REPORT_CLIENT"
    } else {
        "OPENIEC61850_OWNED_REPORT_CLIENT"
    })
    .unwrap();
    let domain = b"ILD0";
    let items = ["LLN0$ST$a", "LLN0$ST$b", "LLN0$ST$c", "LLN0$ST$d"];
    let mut model = FixedMmsModel::new_variables(
        b"vendor",
        b"model",
        b"1",
        items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let mut encoded_value = Vec::new();
                openiec61850_mms::data::encode_data(
                    &Data::OctetString(&[u8::try_from(index).unwrap(); 200]),
                    &mut encoded_value,
                )
                .unwrap();
                FixedVariable {
                    domain: domain.to_vec(),
                    item: item.as_bytes().to_vec(),
                    encoded_value,
                }
            })
            .collect(),
        FixedModelLimits::default(),
    )
    .unwrap();
    let set = "ILD0/LLN0$set";
    model
        .data_sets
        .define_static(
            set.into(),
            items.iter().map(|item| format!("ILD0/{item}")).collect(),
        )
        .unwrap();
    model
        .add_report_control(
            domain,
            b"LLN0$BR$b",
            super::ReportConfig {
                report_id: "resegment".into(),
                data_set: set.into(),
                class: super::ReportClass::Buffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: super::TriggerOptions::all(),
            },
            super::ReportLimits::default(),
        )
        .unwrap();
    model
        .configure_report_options("ILD0/LLN0$BR$b", [0x7b, 0x80])
        .unwrap();
    let owner = AssociationId(99);
    let report = &mut model.reports[0];
    report.core.reserve(owner).unwrap();
    report
        .core
        .write_attribute(owner, A::ReportEnabled, &[0x83, 1, 0xff], 0)
        .unwrap();
    for tick in 0..=u64::from(interrupt) {
        for index in 0..items.len() {
            report
                .core
                .record_data(
                    index,
                    &Data::OctetString(&[u8::try_from(index).unwrap(); 200]),
                    InclusionReason::DataChange,
                    tick,
                )
                .unwrap();
        }
        let stored = report.core.poll_with_entry_limit(tick, 4).unwrap().unwrap();
        assert_eq!(stored.entries.len(), 4);
        assert!(!stored.more_segments);
        report
            .buffered
            .retain(stored, [0, 0, 0, 1 + u8::try_from(tick).unwrap(), 0, 1]);
    }
    report.disconnect(owner, u64::from(interrupt));
    let mut server = crate::StdIedServer::bind_unsecured(
        "127.0.0.1:0".parse().unwrap(),
        model,
        Application,
        limits(),
    )
    .unwrap();
    if interrupt {
        // Entry 1 takes two PDUs. Admit only segment zero of entry 2.
        server.model_mut().reports[0].profile_stop_after = Some(3);
        let output = run_report_peer(&mut server, &peer, "--cut-segment", "CHECKPOINT ");
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(3_000, &clock, &NeverCancel);
        let deadline = Instant::now() + Duration::from_secs(3);
        while server.usage().connections != 0 {
            assert!(Instant::now() < deadline, "old TCP connection still active");
            server.poll(context, clock.now_ms()).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        let report = &mut server.model_mut().reports[0];
        assert_eq!(report.profile_emitted, 3);
        assert!(report.pending.is_none());
        assert_eq!(report.buffered.profile_records(), 2);
        report.profile_stop_after = None;
        let resume = output
            .lines()
            .find_map(|line| line.strip_prefix("CHECKPOINT "))
            .unwrap();
        run_report_peer(
            &mut server,
            &peer,
            &format!("--resume-segment={resume}"),
            if independent {
                "INDEPENDENT INTERRUPTED REPLAY PASS"
            } else {
                "UPSTREAM INTERRUPTED REPLAY PASS"
            },
        );
        assert_eq!(server.model().reports[0].profile_emitted, 5);
        println!("BRCB TCP CUT admitted=3 connections=0 replayed=2");
        return;
    }
    run_report_peer(
        &mut server,
        &peer,
        "--resegment",
        "UPSTREAM BRCB RESEGMENT PASS",
    );
}

fn server(history: usize, pending: usize) -> crate::StdIedServer<Application> {
    crate::StdIedServer::bind_unsecured(
        "127.0.0.1:0".parse().unwrap(),
        prepared_model(history, pending),
        Application,
        limits(),
    )
    .unwrap()
}

fn prepared_model(history: usize, pending: usize) -> crate::fixed_model::FixedMmsModel {
    let mut model = super::model(history, pending, "fresh");
    model.reports[0].options = [0x7b, 0x80];
    model.reports[0].disconnect(super::AssociationId(8), 0);
    model
}

fn limits() -> FixedServerLimits {
    FixedServerLimits {
        admission: AdmissionLimits {
            max_connections: 2,
            max_handshakes: 2,
            max_buffered_octets: 16 * 1024 * 1024,
        },
        buffered_octets_per_connection: 8 * 1024 * 1024,
        handshake_timeout_ms: 10_000,
        association_timeout_ms: 60_000,
        close_timeout_ms: 3_000,
    }
}

#[test]
#[ignore = "Independent pinned upstream client; run run-owned-report-peer-test.py"]
fn pinned_upstream_owned_report_client() {
    let peer = std::env::var_os("OPENIEC61850_OWNED_REPORT_CLIENT")
        .expect("explicit peer executable required");
    let mut server = server(8, 8);
    reinstall_buffered_neighbor(server.model_mut());
    let port = server.local_address().unwrap().port();
    let mut child = Process(Some(
        Command::new(&peer)
            .arg(port.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(20_000, &clock, &NeverCancel);
    let stop = Instant::now() + Duration::from_secs(20);
    while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(Instant::now() < stop, "owned upstream report deadline");
        server.poll(context, clock.now_ms()).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let output = child.0.take().unwrap().wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("UPSTREAM OWNED REPORT PASS initial=16 resumed=4 gi=1 entryid=1 sequence=1 timestamp=1 release=2"));
    // Consume the final EOF/lifecycle turn without creating more process events.
    for _ in 0..8 {
        server.poll(context, clock.now_ms()).unwrap();
    }
    assert_eq!(server.model().reports[0].core.engine().profile_pending(), 0);
    assert_eq!(server.model().reports[0].buffered.profile_records(), 17);
    assert_eq!(server.model().reports[1].buffered.profile_records(), 0);
    println!("{text}OWNED IED REPORT PASS history=17 pending=0");
    println!("OWNED BRCB REINSTALL PASS survivor_history=17 restored_history=0");
    let report_name = |item_id| openiec61850_mms::variable_access::ObjectName::DomainSpecific {
        domain_id: b"ILD0",
        item_id,
    };
    check_report_name_collisions(server.model_mut());
    run_report_peer(
        &mut server,
        &peer,
        "--collision",
        "UPSTREAM REPORT COLLISION PASS",
    );
    server
        .model_mut()
        .rename_report_controls(&[(report_name(b"LLN0$BR$b"), report_name(b"LLN0$BR$renamed"))])
        .unwrap();
    assert_eq!(server.model().reports[0].buffered.profile_records(), 17);
    run_report_peer(
        &mut server,
        &peer,
        "--buffered-rename",
        "UPSTREAM BRCB RENAME PASS",
    );
    assert_eq!(server.model().reports[0].buffered.profile_records(), 17);
    server
        .model_mut()
        .rename_data_sets_with_observers(
            &[(
                crate::data_set::DataSetScope::Static,
                "ILD0/LLN0$set",
                "ILD0/LLN0$moved",
            )],
            true,
        )
        .unwrap();
    assert_eq!(server.model().reports[0].buffered.profile_records(), 0);
    run_report_peer(
        &mut server,
        &peer,
        "--buffered-move",
        "UPSTREAM BRCB MOVE PASS",
    );
    assert_eq!(server.model().reports[0].buffered.profile_records(), 1);
}

#[test]
fn retained_brcb_reservation_blocks_engineering_until_expiry() {
    use crate::data_set::DataSetScope;
    use crate::fixed_model::FixedModelError;
    use openiec61850_mms::variable_access::{ObjectName, VariableSpecification, WriteResult};

    let mut model = prepared_model(8, 0);
    let name = |item_id| ObjectName::DomainSpecific {
        domain_id: b"ILD0",
        item_id,
    };
    let source = name(b"LLN0$BR$b");
    let destination = name(b"LLN0$BR$renamed");
    let moved = [(DataSetScope::Static, "ILD0/LLN0$set", "ILD0/LLN0$moved")];
    let owner = super::AssociationId(41);
    model
        .set_report_peer(owner, b"reservation owner", &[127, 0, 0, 1])
        .unwrap();
    assert_eq!(
        model
            .write_remote(
                &VariableSpecification {
                    name: name(b"LLN0$BR$b$ResvTms"),
                    alternate_access: None,
                },
                &super::Data::Integer(1),
                owner
            )
            .unwrap(),
        WriteResult::Success
    );
    model.disconnect(owner);
    model.set_time(999);
    assert!(matches!(
        model.remove_report_controls(&[source], true),
        Err(FixedModelError::AccessDenied)
    ));
    assert!(matches!(
        model.rename_report_controls(&[(source, destination)]),
        Err(FixedModelError::AccessDenied)
    ));
    assert!(matches!(
        model.rename_data_sets_with_observers(&moved, true),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(model.reports[0].static_seed().item, b"LLN0$BR$b");
    assert_eq!(model.reports[0].bound_data_set().reference, "ILD0/LLN0$set");
    assert_eq!(model.reports[0].buffered.profile_records(), 8);

    model.set_time(1000);
    model
        .rename_report_controls(&[(source, destination)])
        .unwrap();
    assert_eq!(model.reports[0].buffered.profile_records(), 8);
    model.rename_data_sets_with_observers(&moved, true).unwrap();
    assert_eq!(model.reports[0].static_seed().configuration_revision, 2);
    assert_eq!(model.reports[0].buffered.profile_records(), 0);
    model.remove_report_controls(&[destination], false).unwrap();
}

#[test]
fn disconnected_brcb_set_move_requires_explicit_history_discard() {
    use crate::data_set::DataSetScope;
    let mut model = prepared_model(8, 8);
    let rows = [(DataSetScope::Static, "ILD0/LLN0$set", "ILD0/LLN0$moved")];
    assert!(matches!(
        model.rename_data_sets_with_observers(&rows, false),
        Err(crate::fixed_model::FixedModelError::AccessDenied)
    ));
    assert!(
        model
            .data_sets
            .static_definition("ILD0/LLN0$moved")
            .is_none()
    );
    assert_eq!(model.reports[0].static_seed().configuration_revision, 1);
    assert_eq!(model.reports[0].buffered.profile_records(), 8);
    assert_eq!(model.reports[0].core.engine().profile_pending(), 8);

    model.rename_data_sets_with_observers(&rows, true).unwrap();
    assert!(model.data_sets.static_definition("ILD0/LLN0$set").is_none());
    assert_eq!(
        model.reports[0].bound_data_set().reference,
        "ILD0/LLN0$moved"
    );
    assert_eq!(model.reports[0].static_seed().configuration_revision, 2);
    assert_eq!(model.reports[0].buffered.profile_records(), 0);
    assert_eq!(model.reports[0].core.engine().profile_pending(), 0);
}

fn bounded_report_model() -> crate::fixed_model::FixedMmsModel {
    use crate::fixed_model::{FixedMmsModel, FixedModelLimits, FixedVariable};
    let mut model = FixedMmsModel::new_variables(
        b"vendor",
        b"bounded",
        b"1",
        vec![FixedVariable {
            domain: b"ILD0".to_vec(),
            item: b"LLN0$ST$value".to_vec(),
            encoded_value: vec![0x83, 1, 0xff],
        }],
        FixedModelLimits {
            max_identifier_length: 32,
            ..Default::default()
        },
    )
    .unwrap();
    model
        .data_sets
        .define_static("ILD0/LLN0$set".into(), vec!["ILD0/LLN0$ST$value".into()])
        .unwrap();
    model
}

#[test]
#[ignore = "Pinned upstream MMS client; run run-owned-report-peer-test.py"]
fn pinned_upstream_owned_report_editions() {
    use crate::fixed_model::{ReportEdition, StaticReportControl};
    let peer = std::env::var_os("OPENIEC61850_OWNED_REPORT_CLIENT").unwrap();
    let options = [false, true];
    let profiles = core::iter::once((ReportEdition::Edition1, false, false)).chain(
        options.into_iter().flat_map(|owner| {
            options.map(|resv_tms| (ReportEdition::Edition2 { owner, resv_tms }, owner, resv_tms))
        }),
    );
    for (edition, owner, reservation) in profiles {
        let mut model = bounded_report_model();
        model.set_report_edition(edition).unwrap();
        let ur = StaticReportControl {
            domain: b"ILD0",
            item: b"LLN0$RP$r",
            report_id: "r",
            data_set: "ILD0/LLN0$set",
            class: super::ReportClass::Unbuffered,
            configuration_revision: 1,
            buffer_time: 0,
            integrity_period: None,
            triggers: super::TriggerOptions::all(),
            limits: super::ReportLimits::default(),
            options: [0; 2],
        };
        let br = StaticReportControl {
            item: b"LLN0$BR$b",
            class: super::ReportClass::Buffered,
            ..ur
        };
        model.apply_static_report_controls(&[ur, br], 4096).unwrap();
        assert!(model.set_report_edition(ReportEdition::Edition1).is_err());
        let mut server = crate::StdIedServer::bind_unsecured(
            "127.0.0.1:0".parse().unwrap(),
            model,
            Application,
            limits(),
        )
        .unwrap();
        run_report_peer(
            &mut server,
            &peer,
            &format!("--edition-{}{}", u8::from(owner), u8::from(reservation)),
            "UPSTREAM REPORT EDITION PASS",
        );
    }
}

#[test]
#[ignore = "Pinned upstream MMS client; run run-owned-report-peer-test.py"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn pinned_upstream_owned_report_identifier_limit() {
    use crate::fixed_model::{FixedModelError, FixedVariable, StaticReportControl};
    use openiec61850_mms::variable_access::ObjectName;

    let mut model = bounded_report_model();
    let name = |item_id| ObjectName::DomainSpecific {
        domain_id: b"ILD0",
        item_id,
    };
    for (class, exact, renamed, too_long, temporary) in [
        (
            super::ReportClass::Buffered,
            b"LLN0$BR$abcdefghijkl".as_slice(),
            b"LLN0$BR$ABCDEFGHIJKL".as_slice(),
            b"LLN0$BR$abcdefghijklm".as_slice(),
            b"LLN0$BR$tmp".as_slice(),
        ),
        (
            super::ReportClass::Unbuffered,
            b"LLN0$RP$abcdefghijklmno",
            b"LLN0$RP$ABCDEFGHIJKLMNO",
            b"LLN0$RP$abcdefghijklmnop",
            b"LLN0$RP$tmp",
        ),
    ] {
        let row = StaticReportControl {
            domain: b"ILD0",
            item: exact,
            report_id: "bounded",
            data_set: "ILD0/LLN0$set",
            class,
            configuration_revision: 1,
            buffer_time: 0,
            integrity_period: None,
            triggers: super::TriggerOptions::all(),
            limits: super::ReportLimits::default(),
            options: [0; 2],
        };
        let temp = StaticReportControl {
            item: temporary,
            ..row
        };
        let bad = StaticReportControl {
            item: too_long,
            ..row
        };
        assert!(matches!(
            model.apply_static_report_controls(&[temp, bad], 4096),
            Err(FixedModelError::InvalidIdentifier)
        ));
        model
            .apply_static_report_controls(&[row, temp], 4096)
            .unwrap();
        assert!(matches!(
            model.rename_report_controls(&[
                (name(exact), name(renamed)),
                (name(temporary), name(too_long))
            ]),
            Err(FixedModelError::InvalidIdentifier)
        ));
        model
            .rename_report_controls(&[(name(exact), name(renamed))])
            .unwrap();
        model
            .remove_report_controls(&[name(temporary)], false)
            .unwrap();
        let declaration = |domain: &[u8], item: &[u8]| {
            (
                FixedVariable {
                    domain: domain.to_vec(),
                    item: item.to_vec(),
                    encoded_value: vec![0x83, 1, 0xff],
                },
                openiec61850_mms::variable_access::type_description::TypeDescription::Boolean,
            )
        };
        let field = [renamed, b"$ConfRev"].concat();
        for occupied in [renamed, field.as_slice()] {
            assert!(matches!(
                model.add_variables(vec![
                    declaration(b"ILD0", temporary),
                    declaration(b"ILD0", occupied),
                ]),
                Err(FixedModelError::DuplicateVariable)
            ));
            let (variable, kind) = declaration(b"ILD1", occupied);
            model.add_variable(variable, kind).unwrap();
        }
    }
    let mut server = crate::StdIedServer::bind_unsecured(
        "127.0.0.1:0".parse().unwrap(),
        model,
        Application,
        limits(),
    )
    .unwrap();
    let peer = std::env::var_os("OPENIEC61850_OWNED_REPORT_CLIENT").unwrap();
    run_report_peer(
        &mut server,
        &peer,
        "--identifier-limit",
        "UPSTREAM REPORT IDENTIFIER LIMIT PASS",
    );
}

fn check_report_name_collisions(model: &mut crate::fixed_model::FixedMmsModel) {
    use crate::fixed_model::{FixedModelError, FixedVariable, StaticReportControl};
    use openiec61850_mms::variable_access::{ObjectName, type_description::TypeDescription};

    let occupied = b"LLN0$BR$occupied";
    model
        .add_variable(
            FixedVariable {
                domain: b"ILD0".to_vec(),
                item: occupied.to_vec(),
                encoded_value: vec![0x83, 1, 0xff],
            },
            TypeDescription::Boolean,
        )
        .unwrap();
    let temporary = StaticReportControl {
        domain: b"ILD0",
        item: b"LLN0$BR$temporary",
        report_id: "temporary",
        data_set: "ILD0/LLN0$set",
        ..model.reports[0].static_seed()
    };
    let conflict = StaticReportControl {
        item: occupied,
        ..temporary
    };
    assert!(matches!(
        model.apply_static_report_controls(&[temporary, conflict], 4096),
        Err(FixedModelError::DuplicateVariable)
    ));
    let name = |item_id| ObjectName::DomainSpecific {
        domain_id: b"ILD0",
        item_id,
    };
    assert!(matches!(
        model.rename_report_controls(&[
            (name(b"LLN0$BR$neighbor"), name(temporary.item)),
            (name(b"LLN0$BR$b"), name(occupied)),
        ]),
        Err(FixedModelError::DuplicateVariable)
    ));
    assert_eq!(model.reports.len(), 2);
    assert_eq!(model.reports[0].buffered.profile_records(), 17);
}

fn reinstall_buffered_neighbor(model: &mut crate::fixed_model::FixedMmsModel) {
    use openiec61850_mms::variable_access::ObjectName;

    let seed = crate::fixed_model::StaticReportControl {
        domain: b"ILD0",
        item: b"LLN0$BR$neighbor",
        report_id: "neighbor",
        data_set: "ILD0/LLN0$set",
        ..model.reports[0].static_seed()
    };
    model.apply_static_report_controls(&[seed], 4096).unwrap();
    model.reports.swap(0, 1);
    let neighbor = &mut model.reports[0];
    let owner = super::AssociationId(8);
    neighbor.core.reserve(owner).unwrap();
    neighbor
        .core
        .write_attribute(owner, super::A::ReportEnabled, &[0x83, 1, 0xff], 0)
        .unwrap();
    neighbor
        .core
        .record_data(
            0,
            &super::Data::Boolean(true),
            super::InclusionReason::DataChange,
            0,
        )
        .unwrap();
    let entry = neighbor.core.poll_with_entry_limit(0, 1).unwrap().unwrap();
    neighbor.buffered.retain(entry, [0; 6]);
    neighbor.disconnect(owner, 0);
    let name = ObjectName::DomainSpecific {
        domain_id: seed.domain,
        item_id: seed.item,
    };
    assert!(matches!(
        model.remove_report_controls(&[name], false),
        Err(crate::fixed_model::FixedModelError::AccessDenied)
    ));
    assert_eq!(model.reports[0].buffered.profile_records(), 1);
    model.remove_report_controls(&[name], true).unwrap();
    assert_eq!(model.reports[0].buffered.profile_records(), 8);
    assert_eq!(model.reports[0].core.engine().profile_pending(), 8);
    model.apply_static_report_controls(&[seed], 4096).unwrap();
    assert_eq!(model.reports[1].buffered.profile_records(), 0);
    assert_eq!(model.reports[1].core.engine().profile_pending(), 0);
}

#[test]
#[ignore = "Independent pinned upstream client; run run-owned-report-peer-test.py"]
fn pinned_upstream_owned_report_branch() {
    let peer = std::env::var_os("OPENIEC61850_OWNED_REPORT_CLIENT")
        .expect("explicit peer executable required");
    let mut model = crate::fixed_model::tests::report_projections::branch_report_model();
    model
        .add_report_control(
            b"LD0",
            b"LLN0$BR$b",
            super::ReportConfig {
                report_id: "branch-buffer".into(),
                data_set: "LD0/LLN0$branches".into(),
                class: super::ReportClass::Buffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: super::TriggerOptions::all(),
            },
            super::ReportLimits::default(),
        )
        .unwrap();
    model
        .configure_report_options("LD0/LLN0$BR$b", [0x7b, 0x80])
        .unwrap();
    let mut server = crate::StdIedServer::bind_unsecured(
        "127.0.0.1:0".parse().unwrap(),
        model,
        Application,
        limits(),
    )
    .unwrap();
    run_report_peer(
        &mut server,
        &peer,
        "--branch",
        "UPSTREAM BRANCH REPORT PASS confrev=8 gi=2 dchg=1 unselected=0 replay=1",
    );
}

#[test]
#[ignore = "Independent pinned upstream client; run run-owned-report-peer-test.py"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn pinned_upstream_owned_report_set_migration() {
    use crate::data_set::DataSetScope;
    let peer = std::env::var_os("OPENIEC61850_OWNED_REPORT_CLIENT")
        .expect("explicit peer executable required");
    let mut model = crate::fixed_model::tests::report_projections::branch_report_model();
    model
        .add_log_control(
            b"LD0",
            b"LLN0$LG$shared",
            "LD0/LLN0$scalar",
            "LD0/LLN0$journal",
            0,
            0x40,
        )
        .unwrap();
    let mut server = crate::StdIedServer::bind_unsecured(
        "127.0.0.1:0".parse().unwrap(),
        model,
        Application,
        limits(),
    )
    .unwrap();
    run_report_peer(
        &mut server,
        &peer,
        "--before-move",
        "UPSTREAM SET MOVE BEFORE PASS",
    );
    // Change the membership under the original name before moving the set.
    // Both observers must follow the selected element through both transactions.
    use openiec61850_mms::variable_access::{
        AlternateAccess, NamedVariableListWithAccess, ObjectName, VariableSpecification,
        encode_define_named_variable_list_request_with_access,
    };
    let name = |item_id| ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id,
    };
    let mut definition = Vec::new();
    encode_define_named_variable_list_request_with_access(
        1,
        &NamedVariableListWithAccess {
            name: name(b"LLN0$scalar"),
            variables: vec![VariableSpecification {
                name: name(b"MMXU1$ST$Obj$Nested$Public"),
                alternate_access: Some(AlternateAccess::Index(2)),
            }],
        },
        &mut definition,
    )
    .unwrap();
    server
        .model_mut()
        .replace_data_sets_with_observers(&[(DataSetScope::Static, &definition)], 4096, false)
        .unwrap();
    server
        .model_mut()
        .rename_data_sets_with_observers(
            &[(DataSetScope::Static, "LD0/LLN0$scalar", "LD0/LLN0$moved")],
            false,
        )
        .unwrap();
    run_report_peer(
        &mut server,
        &peer,
        "--after-move",
        "UPSTREAM SET MOVE AFTER PASS",
    );
    let model = server.model_mut();
    let report_name = openiec61850_mms::variable_access::ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$RP$r",
    };
    let log_name = openiec61850_mms::variable_access::ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$LG$shared",
    };
    let seed = crate::fixed_model::StaticReportControl {
        domain: b"LD0",
        item: b"LLN0$RP$r",
        report_id: "LD0/LLN0$RP$r",
        data_set: "LD0/LLN0$moved",
        ..model.reports[0].static_seed()
    };
    model.remove_report_controls(&[report_name], false).unwrap();
    model.remove_log_controls(&[log_name]).unwrap();
    model
        .data_sets_mut()
        .define_dynamic(super::AssociationId(0), seed.data_set.into(), Vec::new())
        .unwrap();
    model.apply_static_report_controls(&[seed], 4096).unwrap();
    model
        .add_log_control(
            b"LD0",
            b"LLN0$LG$shared",
            seed.data_set,
            "LD0/LLN0$journal",
            0,
            0x40,
        )
        .unwrap();
    run_report_peer(
        &mut server,
        &peer,
        "--after-reinstall",
        "UPSTREAM SET REINSTALL PASS",
    );
}

fn run_report_peer(
    server: &mut crate::StdIedServer<Application>,
    peer: &std::ffi::OsStr,
    mode: &str,
    marker: &str,
) -> String {
    let mut child = Process(Some(
        Command::new(peer)
            .arg(server.local_address().unwrap().port().to_string())
            .arg(mode)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(10_000, &clock, &NeverCancel);
    let stop = Instant::now() + Duration::from_secs(10);
    while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(Instant::now() < stop, "upstream report deadline for {mode}");
        server.poll(context, clock.now_ms()).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let output = child.0.take().unwrap().wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{text}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains(marker), "{text}");
    // The child can exit just before the server observes its final transport EOF.
    for _ in 0..8 {
        server.poll(context, clock.now_ms()).unwrap();
    }
    print!("{text}");
    text.into_owned()
}

#[test]
#[ignore = "requires both pinned report clients"]
fn independent_report_delivery() {
    for name in [
        "OPENIEC61850_OWNED_REPORT_CLIENT",
        "OPENIEC61850_INDEPENDENT_REPORT_CLIENT",
    ] {
        let peer = std::env::var_os(name).expect("missing report peer");
        let mut server = server(8, 8);
        let model = server.model_mut();
        model
            .add_report_control(
                b"ILD0",
                b"LLN0$RP$r",
                super::ReportConfig {
                    report_id: "live".into(),
                    data_set: "ILD0/LLN0$set".into(),
                    class: super::ReportClass::Unbuffered,
                    configuration_revision: 1,
                    buffer_time: 0,
                    integrity_period: None,
                    triggers: super::TriggerOptions::all(),
                },
                super::ReportLimits::default(),
            )
            .unwrap();
        model.reports[1].options = [0x10, 0];
        run_report_peer(&mut server, &peer, "--delivery", "REPORT DELIVERY PASS");
        assert_eq!(server.model().reports[0].buffered.profile_records(), 17);
        println!("{name} REPORT DELIVERY PASS");
    }
}

#[test]
#[ignore = "requires both pinned report clients"]
fn independent_report_delivery_segments() {
    segmented_history(true, false);
    segmented_history(true, true);
}

#[test]
#[ignore = "requires both pinned journal clients"]
fn paired_journal_pages() {
    use crate::logging::{LogLimits, LogStore};
    use openiec61850_mms::journal::JournalLimits;
    const LOG: &str = "ILD0/LLN0$log";
    for key in [
        "OPENIEC61850_UPSTREAM_JOURNAL",
        "OPENIEC61850_INDEPENDENT_JOURNAL",
    ] {
        let peer = std::env::var_os(key).expect("missing journal client");
        let mut server = server(8, 8);
        let model = server.model_mut();
        for (reference, tag, bias, count) in [
            (LOG, "sample", 0, 5),
            ("ILD0/LLN0$other", "otherSample", 100, 4),
            ("ILD0/LLN0$private", "sample", 200, 5),
            ("ILD0/LLN0$restricted", "restrictedSample", 300, 5),
        ] {
            model
                .add_journal(
                    reference.into(),
                    tag.into(),
                    LogStore::new(LogLimits::default()).unwrap(),
                    JournalLimits {
                        max_entries: 2,
                        encoding: openiec61850_mms::journal::JournalVariableEncoding::ContextTagged,
                        ..JournalLimits::default()
                    },
                )
                .unwrap();
            for (id, offset) in (1_u64..).zip([0, 1, 1, 1, 2]).take(count) {
                assert_eq!(
                    model
                        .append_journal(
                            reference,
                            1_700_000_000_000 + offset,
                            0,
                            &super::Data::Unsigned(id + bias)
                        )
                        .unwrap(),
                    id
                );
            }
        }
        run_report_peer(&mut server, &peer, "--journal", "JOURNAL PAGES PASS");
        println!("{key} JOURNAL PAGES PASS");
    }
}
