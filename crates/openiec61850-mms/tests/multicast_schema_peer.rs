//! Opt-in original consumer of a pinned upstream public-API GO/MS server.
#![cfg(all(feature = "std", feature = "scl"))]
use openiec61850_mms::ied::multicast_schema::MulticastRevisionEncoding as Encoding;
use openiec61850_mms::{
    IedClient,
    ied::{
        DataSetReference, IedClientConfig, IedError,
        multicast_schema::{
            MulticastControlProfile as Profile, MulticastControlReference as Reference,
            MulticastSchemaEvent, MulticastSchemaExpectation as Expected, MulticastSchemaSnapshot,
            ObservedMulticastSchemas,
        },
        schema_snapshot::SchemaSnapshotLimits,
        scl_values::ProjectionReason as R,
    },
    variable_access::type_description::TypeDescription as T,
};
use openiec61850_platform::{
    CancellationToken, NeverCancel, OperationContext, StdTcpStream, SystemMonotonicClock,
};
use std::{net::SocketAddr, time::Duration};
type Client = IedClient<StdTcpStream>;
type PeerError = <StdTcpStream as openiec61850_platform::ByteStream>::Error;
fn connect(address: SocketAddr, ctx: OperationContext<'_>) -> Client {
    IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), ctx).unwrap()
}
fn reference(profile: Profile, missing: bool) -> Reference {
    Reference::new(
        profile,
        "PeerLD0",
        "LLN0",
        if missing {
            "missing"
        } else if profile == Profile::Goose {
            "gcb"
        } else {
            "svcb"
        },
    )
    .unwrap()
}
fn expectation(profile: Profile) -> Expected {
    Expected {
        data_set: DataSetReference::parse("PeerLD0/LLN0.inputs").unwrap(),
        identifier: if profile == Profile::Goose {
            "native-goose"
        } else {
            "native-sv"
        }
        .into(),
        configuration_revision: if profile == Profile::Goose { 7 } else { 11 },
    }
}
fn inspect_root(client: &mut Client, profile: Profile, ctx: OperationContext<'_>) {
    let id = client
        .mms_mut()
        .variable_attributes(
            reference(profile, false).object_name(),
            openiec61850_mms::variable_access::type_description::TypeLimits::default(),
            ctx.deadline_ms(),
        )
        .unwrap();
    loop {
        match client.poll(ctx, ctx.now_ms()).unwrap() {
            openiec61850_mms::client::MmsClientEvent::Progress => {}
            openiec61850_mms::client::MmsClientEvent::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            openiec61850_mms::client::MmsClientEvent::Service {
                invoke_id,
                result: openiec61850_mms::client::ServiceResult::VariableAttributes(attributes),
            } => {
                assert_eq!(invoke_id, id);
                println!("MULTICAST ROOT {profile:?} {:?}", attributes.description);
                return;
            }
            _ => panic!("unexpected root inspection response"),
        }
    }
}
fn drive(
    operation: &mut MulticastSchemaSnapshot<PeerError>,
    client: &mut Client,
    ctx: OperationContext<'_>,
) -> Result<ObservedMulticastSchemas, IedError<PeerError>> {
    loop {
        match operation.poll(client, ctx, ctx.now_ms())? {
            MulticastSchemaEvent::Complete(observed) => return Ok(observed),
            MulticastSchemaEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
            MulticastSchemaEvent::Progress => {}
            MulticastSchemaEvent::InformationReport(_) => panic!("unexpected report"),
        }
    }
}
fn observe(
    client: &mut Client,
    profile: Profile,
    ctx: OperationContext<'_>,
) -> ObservedMulticastSchemas {
    let mut operation = client
        .begin_multicast_schema_snapshot(
            &reference(profile, false),
            &expectation(profile),
            SchemaSnapshotLimits::default(),
            ctx.deadline_ms(),
        )
        .unwrap();
    let observed = drive(&mut operation, client, ctx).unwrap_or_else(|error| {
        panic!(
            "{profile:?}: {error:?}; diagnostic={:?}",
            operation.diagnostic()
        )
    });
    assert_eq!(
        observed.binding().identifier(),
        expectation(profile).identifier
    );
    assert_eq!(observed.binding().data_set(), "PeerLD0/LLN0$inputs");
    assert_eq!(
        observed.binding().configuration_revision(),
        expectation(profile).configuration_revision
    );
    assert_eq!(
        observed.data_set_schemas().schemas(),
        &[T::Boolean, T::Integer(32)]
    );
    assert_eq!(observed.data_set_schemas().indexed_array_count(1), Some(3));
    assert!(observed.matches_client(client));
    observed
}
fn refusals(client: &mut Client, profile: Profile, ctx: OperationContext<'_>) {
    for case in 0..6 {
        let mut expected = expectation(profile);
        let mut limits = SchemaSnapshotLimits::default();
        let reason = match case {
            0 => {
                expected.identifier = "different".into();
                R::ControlIdentityMismatch
            }
            1 => {
                expected.configuration_revision += 1;
                R::RevisionMismatch
            }
            2 => {
                expected.data_set = DataSetReference::parse("PeerLD0/LLN0.other").unwrap();
                R::DataSetMismatch
            }
            3 => {
                limits.max_members = 1;
                R::Quota
            }
            4 => {
                limits.max_schema_octets = 1;
                R::Quota
            }
            _ => R::PeerService,
        };
        let mut operation = client
            .begin_multicast_schema_snapshot(
                &reference(profile, case == 5),
                &expected,
                limits,
                ctx.deadline_ms(),
            )
            .unwrap();
        let outcome = drive(&mut operation, client, ctx);
        assert!(outcome.is_err(), "unexpected admission case={case}");
        let diagnostic = operation.diagnostic().unwrap();
        if case == 5 {
            assert!(
                matches!(diagnostic.reason, R::PeerAccess | R::PeerService),
                "{diagnostic:?}"
            );
        } else {
            assert_eq!(diagnostic.reason, reason, "{profile:?} case={case}");
        }
        assert_eq!(
            client.state(),
            openiec61850_mms::client::MmsClientState::Ready
        );
    }
}
fn observe_high(client: &mut Client, profile: Profile, ctx: OperationContext<'_>) {
    let reference = Reference::new(
        profile,
        "PeerLD0",
        "LLN0",
        if profile == Profile::Goose {
            "gcbHigh"
        } else {
            "svcbHigh"
        },
    )
    .unwrap();
    let mut expected = expectation(profile);
    expected.configuration_revision = 0x8000_0001;
    let mut operation = client
        .begin_multicast_schema_snapshot(
            &reference,
            &expected,
            SchemaSnapshotLimits::default(),
            ctx.deadline_ms(),
        )
        .unwrap();
    let observed = drive(&mut operation, client, ctx).unwrap();
    assert_eq!(observed.binding().configuration_revision(), 0x8000_0001);
    let (encoding, wire) = if profile == Profile::Goose {
        (Encoding::Unsigned32, 2_147_483_649)
    } else {
        (Encoding::Signed32Bits, -2_147_483_647)
    };
    assert_eq!(observed.binding().revision_encoding(), encoding);
    assert_eq!(observed.binding().wire_revision(), wire);
    assert!(observed.matches_client(client));
    println!("MULTICAST HIGH {profile:?} revision=2147483649 wire={wire} encoding={encoding:?}");
}
#[test]
#[ignore = "requires run-multicast-schema-peer-test.py and its pinned independent server"]
fn pinned_multicast_schema_peer() {
    let address: SocketAddr = std::env::var("OPENIEC61850_MULTICAST_SCHEMA_PEER")
        .expect("explicit local peer")
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(60_000, &clock, &NeverCancel);
    for profile in [
        Profile::Goose,
        Profile::MulticastSampledValuesSignedRevision,
    ] {
        let mut client = connect(address, ctx);
        inspect_root(&mut client, profile, ctx);
        let mut foreign = connect(address, ctx);
        let mut operation = client
            .begin_multicast_schema_snapshot(
                &reference(profile, false),
                &expectation(profile),
                SchemaSnapshotLimits::default(),
                ctx.deadline_ms(),
            )
            .unwrap();
        assert!(operation.poll(&mut foreign, ctx, ctx.now_ms()).is_err());
        assert_eq!(operation.diagnostic().unwrap().reason, R::ForeignClient);
        let observed = drive(&mut operation, &mut client, ctx).unwrap_or_else(|error| {
            panic!(
                "{profile:?}: {error:?}; diagnostic={:?}",
                operation.diagnostic()
            )
        });
        assert!(observed.matches_client(&client));
        assert!(!observed.matches_client(&foreign));
        assert_eq!(
            observed.data_set_schemas().schemas(),
            &[T::Boolean, T::Integer(32)]
        );
        refusals(&mut client, profile, ctx);
        if profile == Profile::MulticastSampledValuesSignedRevision {
            let strict = Profile::MulticastSampledValues;
            let mut operation = client
                .begin_multicast_schema_snapshot(
                    &reference(strict, false),
                    &expectation(strict),
                    SchemaSnapshotLimits::default(),
                    ctx.deadline_ms(),
                )
                .unwrap();
            assert!(drive(&mut operation, &mut client, ctx).is_err());
            assert_eq!(operation.diagnostic().unwrap().reason, R::Unsupported);
        }
        foreign.blocking().close(ctx).unwrap();
        let mut stopped = client
            .begin_multicast_schema_snapshot(
                &reference(profile, false),
                &expectation(profile),
                SchemaSnapshotLimits::default(),
                ctx.deadline_ms(),
            )
            .unwrap();
        let cancel = CancellationToken::default();
        cancel.cancel();
        let cancelled = OperationContext::new(ctx.deadline_ms(), &clock, &cancel);
        assert!(
            stopped
                .poll(&mut client, cancelled, cancelled.now_ms())
                .is_err()
        );
        assert_eq!(stopped.diagnostic().unwrap().reason, R::Cancelled);
        assert!(!observed.matches_client(&client));
        let mut replacement = connect(address, ctx);
        assert!(!observed.matches_client(&replacement));
        let renewed = observe(&mut replacement, profile, ctx);
        assert_eq!(renewed.reference().profile(), profile);
        observe_high(&mut replacement, profile, ctx);
        replacement.blocking().close(ctx).unwrap();
        assert!(!renewed.matches_client(&replacement));
    }
    println!(
        "MULTICAST SCHEMA CLIENT PASS families=2 positive=6 refusals=13 foreign=2 cancelled=2 replacements=2 releases=4"
    );
}
