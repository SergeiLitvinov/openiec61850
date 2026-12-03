//! Original frozen-source SCL admission against the public-API native GO/MS peer.
#![cfg(feature = "std")]
use openiec61850_mms::{
    IedClient,
    ied::{
        IedClientConfig, IedError,
        multicast_schema::MulticastControlProfile as Profile,
        scl_values::{ProjectionReason as R, ProjectionStage as Stage},
    },
};
use openiec61850_platform::{
    ByteStream, NeverCancel, OperationContext, StdTcpStream, SystemMonotonicClock,
};
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArraySelection, PublisherBindingLimits,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::multicast::MulticastError;
use openiec61850_server::multicast::{
    SclMulticastSchemaAdmission as Admission, SclMulticastSchemaEvent as Event,
    SclMulticastSchemaLimits as Limits, SclMulticastSchemaSnapshot as Snapshot,
    SclMulticastSchemaSource as Source,
};
use std::{net::SocketAddr, time::Duration};
#[path = "multicast_schema_peer/group.rs"]
mod group;
#[path = "multicast_schema_peer/mutation.rs"]
mod mutation;
#[path = "multicast_schema_peer/report_mutation.rs"]
mod report_mutation;
#[path = "multicast_schema_peer/stream.rs"]
mod stream;
type Client = IedClient<StdTcpStream>;
#[derive(Clone, Copy)]
enum Mode {
    Normal,
    Members,
    Cardinality,
    Type,
    Missing,
}
fn graph(mode: Mode) -> EngineeringDocument {
    let mut xml = include_str!("fixtures/multicast_schema.cid").to_owned();
    match mode {
        Mode::Normal => {}
        Mode::Members => {
            let a = r#"<FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/>"#;
            let b = r#"<FCDA ldInst="LD0" lnClass="LLN0" doName="Samples" daName="values" fc="MX" ix="1"/>"#;
            xml = xml.replace(&format!("{a}{b}"), &format!("{b}{a}"));
        }
        Mode::Cardinality => xml = xml.replace(r#"count="3""#, r#"count="4""#),
        Mode::Type => xml = xml.replace(r#"bType="INT32""#, r#"bType="FLOAT32""#),
        Mode::Missing => {
            xml = xml
                .replace("\"gcb\"", "\"gcbMissing\"")
                .replace("\"svcb\"", "\"svcbMissing\"");
        }
    }
    EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn source(profile: Profile, mode: Mode) -> Source {
    Source::from_document(
        graph(mode),
        if profile == Profile::Goose {
            &[0, 1]
        } else {
            &[2, 3]
        },
        &[
            InputArraySelection { input: 1, index: 1 },
            InputArraySelection { input: 3, index: 1 },
        ],
        0,
        profile,
        PublisherBindingLimits::default(),
    )
    .unwrap()
}
fn drive<S: ByteStream>(
    operation: &mut Snapshot<S::Error>,
    client: &mut IedClient<S>,
    ctx: OperationContext<'_>,
) -> Result<Admission, IedError<S::Error>> {
    loop {
        match operation.poll(client, ctx, ctx.now_ms())? {
            Event::Complete(result) => return Ok(result),
            Event::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
            Event::Progress => {}
            Event::InformationReport(_) => panic!("unexpected report"),
        }
    }
}
fn observe<S: ByteStream>(
    source: &Source,
    client: &mut IedClient<S>,
    ctx: OperationContext<'_>,
) -> Admission {
    let mut operation = source
        .begin(client, Limits::default(), ctx.deadline_ms())
        .unwrap();
    drive(&mut operation, client, ctx)
        .unwrap_or_else(|error| panic!("{error:?}; diagnostic={:?}", operation.diagnostic()))
}
#[test]
fn source_preparation_freezes_explicit_profiles_and_retirement_is_irreversible() {
    let current = source(Profile::Goose, Mode::Normal);
    assert_eq!(current.document().inputs.len(), 4);
    assert!(current.is_current());
    current.retire();
    assert!(!current.is_current());
    let replacement = source(Profile::Goose, Mode::Normal);
    assert!(replacement.is_current());
    assert!(matches!(
        Source::from_document(
            graph(Mode::Normal),
            &[0],
            &[
                InputArraySelection { input: 1, index: 1 },
                InputArraySelection { input: 3, index: 1 }
            ],
            0,
            Profile::MulticastSampledValues,
            PublisherBindingLimits::default()
        ),
        Err(MulticastError::Configuration(
            "multicast schema control profile mismatch"
        ))
    ));
    let cancelled = Source::from_document_cancellable(
        graph(Mode::Normal),
        &[0],
        &[
            InputArraySelection { input: 1, index: 1 },
            InputArraySelection { input: 3, index: 1 },
        ],
        0,
        Profile::Goose,
        PublisherBindingLimits::default(),
        &mut || true,
    );
    let Err(MulticastError::Engineering(error)) = cancelled else {
        panic!("expected original cancellation");
    };
    assert_eq!(error.code, "SCL_CANCELLED");
    let document = EngineeringDocument::parse(
        include_bytes!("fixtures/multicast_schema.cid"),
        DocumentKind::Cid,
        CompatibilityPolicy::Through(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        Source::from_document(
            document,
            &[0],
            &[
                InputArraySelection { input: 1, index: 1 },
                InputArraySelection { input: 3, index: 1 }
            ],
            0,
            Profile::Goose,
            PublisherBindingLimits::default()
        ),
        Err(MulticastError::Configuration(
            "multicast schema requires an exact SCL edition"
        ))
    ));
}
fn mismatches(profile: Profile, client: &mut Client, ctx: OperationContext<'_>) {
    for (mode, reason, stage) in [
        (Mode::Members, R::MemberMismatch, Stage::MembersBefore),
        (Mode::Cardinality, R::ArrayCardinality, Stage::MemberType),
        (Mode::Type, R::SchemaMismatch, Stage::Compile),
        (Mode::Missing, R::PeerService, Stage::ControlTypeBefore),
    ] {
        let invalid = source(profile, mode);
        let mut operation = invalid
            .begin(client, Limits::default(), ctx.deadline_ms())
            .unwrap();
        assert!(drive(&mut operation, client, ctx).is_err());
        let diagnostic = operation.diagnostic().unwrap();
        assert_eq!((diagnostic.reason, diagnostic.stage), (reason, stage));
        assert!(!invalid.is_current());
        assert_eq!(
            client.state(),
            openiec61850_mms::client::MmsClientState::Ready
        );
    }
}
fn quota_keeps_source(
    source: &Source,
    admission: &Admission,
    client: &mut Client,
    ctx: OperationContext<'_>,
) {
    let mut limits = Limits::default();
    limits.projection.max_schema_octets = 1;
    let mut probe = source.begin(client, limits, ctx.deadline_ms()).unwrap();
    assert!(drive(&mut probe, client, ctx).is_err());
    assert_eq!(probe.diagnostic().unwrap().reason, R::Quota);
    assert!(source.is_current());
    assert!(admission.check_application(client).is_ok());
}
fn revoke_pending(
    profile: Profile,
    address: SocketAddr,
    client: &mut Client,
    foreign: &mut Client,
    ctx: OperationContext<'_>,
) {
    let retired = source(profile, Mode::Normal);
    let mut pending = retired
        .begin(client, Limits::default(), ctx.deadline_ms())
        .unwrap();
    retired.retire();
    assert!(pending.poll(foreign, ctx, ctx.now_ms()).is_err());
    assert_eq!(pending.diagnostic().unwrap().reason, R::ForeignClient);
    assert!(pending.poll(client, ctx, ctx.now_ms()).is_err());
    assert_eq!(pending.diagnostic().unwrap().reason, R::SourceRetired);
    assert_ne!(
        client.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
    foreign.blocking().close(ctx).unwrap();
    let mut dropped_client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), ctx).unwrap();
    let dropped = source(profile, Mode::Normal);
    let mut pending = dropped
        .begin(&mut dropped_client, Limits::default(), ctx.deadline_ms())
        .unwrap();
    drop(dropped);
    assert!(
        pending
            .poll(&mut dropped_client, ctx, ctx.now_ms())
            .is_err()
    );
    assert_eq!(pending.diagnostic().unwrap().reason, R::SourceRetired);
    assert_ne!(
        dropped_client.state(),
        openiec61850_mms::client::MmsClientState::Ready
    );
}
#[test]
#[ignore = "requires run-multicast-schema-peer-test.py with pinned independent GO/MS server"]
fn pinned_scl_multicast_schema_peer() {
    let address: SocketAddr = std::env::var("OPENIEC61850_MULTICAST_SCHEMA_PEER")
        .expect("explicit peer")
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let changed_address: SocketAddr = std::env::var("OPENIEC61850_MULTICAST_SCHEMA_CHANGED_PEER")
        .expect("changed peer")
        .parse()
        .unwrap();
    assert!(changed_address.ip().is_loopback());
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(60_000, &clock, &NeverCancel);
    for profile in [
        Profile::Goose,
        Profile::MulticastSampledValuesSignedRevision,
    ] {
        let mut client =
            IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), ctx)
                .unwrap();
        let mut foreign =
            IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), ctx)
                .unwrap();
        let original = source(profile, Mode::Normal);
        let mut short = Limits::default();
        short.projection.max_inputs = 1;
        assert!(
            original
                .begin(&mut client, short, ctx.deadline_ms())
                .is_err()
        );
        assert_eq!(
            client.state(),
            openiec61850_mms::client::MmsClientState::Ready
        );
        let mut operation = original
            .begin(&mut client, Limits::default(), ctx.deadline_ms())
            .unwrap();
        assert!(operation.poll(&mut foreign, ctx, ctx.now_ms()).is_err());
        assert_eq!(operation.diagnostic().unwrap().reason, R::ForeignClient);
        let admitted = drive(&mut operation, &mut client, ctx).unwrap();
        assert!(admitted.matches_source(&original));
        assert!(admitted.check_application(&client).is_ok());
        assert!(!admitted.matches_client(&foreign));
        assert_eq!(admitted.projection().inputs(), 2);
        assert!(!admitted.matches_source(&source(profile, Mode::Normal)));
        quota_keeps_source(&original, &admitted, &mut client, ctx);
        let mut changed =
            IedClient::connect_unsecured_blocking(changed_address, IedClientConfig::default(), ctx)
                .unwrap();
        let mut probe = original
            .begin(&mut changed, Limits::default(), ctx.deadline_ms())
            .unwrap();
        assert!(drive(&mut probe, &mut changed, ctx).is_err());
        assert_eq!(probe.diagnostic().unwrap().reason, R::RevisionMismatch);
        assert!(!original.is_current());
        assert!(admitted.matches_client(&client));
        assert_eq!(
            admitted.check_application(&client).unwrap_err().reason,
            R::SourceRetired
        );
        changed.blocking().close(ctx).unwrap();
        original.retire();
        assert_eq!(
            admitted.check_application(&client).unwrap_err().reason,
            R::SourceRetired
        );
        assert!(
            original
                .begin(&mut client, Limits::default(), ctx.deadline_ms())
                .is_err()
        );
        assert_eq!(admitted.observation().data_set_schemas().schemas().len(), 2);
        let destroyed = source(profile, Mode::Normal);
        let retained = observe(&destroyed, &mut client, ctx);
        drop(destroyed);
        assert_eq!(
            retained.check_application(&client).unwrap_err().reason,
            R::SourceRetired
        );
        assert_eq!(retained.projection().members(), 2);
        stream::exercise(profile, address, &mut client, &mut foreign, ctx);
        mismatches(profile, &mut client, ctx);
        revoke_pending(profile, address, &mut client, &mut foreign, ctx);
    }
    group::exercise(address, ctx);
    mutation::exercise(ctx);
    report_mutation::exercise(ctx);
    println!(
        "MULTICAST STREAM PASS families=2 identity=1 typed=2 backpressure=2 duplicate=2 foreign=2 retired=2 replacement=2 cancelled=2 eof=2"
    );
    println!(
        "PHYSICAL RUST PASS families=2 provenance=2 arrays=2 backpressure=2 foreign=2 mapping_drop=2 source_retired=2 association_changed=2 eof=2 historical_refused=2"
    );
    println!(
        "MULTICAST SCL CLIENT PASS families=2 admitted=4 membership=2 cardinality=2 types=2 missing=2 quota_kept=2 changed=2 retired=2 source_drop=2 pending_retired=2 pending_drop=2 foreign=4"
    );
}

#[path = "multicast_schema_peer/physical.rs"]
mod physical;
#[test]
#[ignore = "requires run-multicast-schema-peer-test.py with the isolated original physical schema peer"]
fn pinned_physical_composition_peer() {
    let address: SocketAddr = std::env::var("OPENIEC61850_PHYSICAL_SCHEMA_PEER")
        .expect("explicit physical peer")
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    physical::exercise(address);
}
