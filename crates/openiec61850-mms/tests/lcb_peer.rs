//! Independently built pinned peer, through original owned IED/MMS APIs; no peer code imported.
#![cfg(feature = "std")]
use openiec61850_mms::{
    client::{MmsClientEvent, ServiceResult},
    data::Data,
    ied::{IedClient, IedClientConfig},
    runner::{OwnedData, ReadResult},
    variable_access::{
        ObjectName, ReadRequest, VariableAccess, VariableAccessLimits, WriteRequest, WriteResult,
        type_description::{TypeDescription, TypeLimits},
    },
};
use openiec61850_platform::{
    MonotonicClock, NeverCancel, OperationContext, StdTcpStream, SystemMonotonicClock,
};
fn name(item: &[u8]) -> ObjectName<'_> {
    ObjectName::DomainSpecific {
        domain_id: b"PeerLD0",
        item_id: item,
    }
}
fn wait(client: &mut IedClient<StdTcpStream>, context: OperationContext<'_>) -> MmsClientEvent {
    loop {
        match client.poll(context, context.now_ms()).unwrap() {
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            event => return event,
        }
    }
}
fn read(
    client: &mut IedClient<StdTcpStream>,
    item: &[u8],
    context: OperationContext<'_>,
) -> OwnedData {
    let id = client
        .mms_mut()
        .read(
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![name(item)]),
            },
            VariableAccessLimits::default(),
            context.deadline_ms(),
        )
        .unwrap();
    let MmsClientEvent::Read {
        invoke_id,
        mut results,
    } = wait(client, context)
    else {
        panic!("Read event")
    };
    assert_eq!(invoke_id, id);
    let ReadResult::Success(value) = results.remove(0) else {
        panic!("Read failed: {item:?}")
    };
    value
}
fn write(
    client: &mut IedClient<StdTcpStream>,
    field: &str,
    value: Data<'_>,
    context: OperationContext<'_>,
) -> bool {
    write_control(client, "first", field, value, context)
}
fn write_control(
    client: &mut IedClient<StdTcpStream>,
    control: &str,
    field: &str,
    value: Data<'_>,
    context: OperationContext<'_>,
) -> bool {
    let item = format!("LLN0$LG${control}${field}");
    let id = client
        .mms_mut()
        .write(
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![name(item.as_bytes())]),
                values: vec![value],
            },
            VariableAccessLimits::default(),
            context.deadline_ms(),
        )
        .unwrap();
    match wait(client, context) {
        MmsClientEvent::Write { invoke_id, results } => {
            assert_eq!(invoke_id, id);
            println!("WRITE {control}.{field}: {results:?}");
            results == [WriteResult::Success]
        }
        MmsClientEvent::Negative { invoke_id, .. } => {
            assert_eq!(invoke_id, id);
            false
        }
        other => panic!("Write event: {other:?}"),
    }
}
#[test]
#[ignore = "Requires run-lcb-peer-test.py and the separately built pinned upstream"]
fn pinned_upstream_lcb_lifecycle() {
    let address: std::net::SocketAddr = std::env::var("OPENIEC61850_LCB_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mode = std::env::var("OPENIEC61850_LCB_MODE").unwrap();
    assert!(matches!(
        mode.as_str(),
        "normal" | "reconnect" | "rebind" | "independent"
    ));
    let clock = SystemMonotonicClock::default();
    let cancel = NeverCancel;
    let context = OperationContext::new(clock.now_ms() + 10_000, &clock, &cancel);
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    check_schema(&mut client, context);
    assert!(write(
        &mut client,
        "DatSet",
        Data::VisibleString(b"PeerLD0/LLN0$set"),
        context
    ));
    assert!(write(
        &mut client,
        "LogRef",
        Data::VisibleString(b"PeerLD0/LLN0$firstlog"),
        context
    ));
    assert!(write(&mut client, "LogEna", Data::Boolean(true), context));
    assert_eq!(
        read(&mut client, b"LLN0$LG$first$LogEna", context),
        OwnedData::Boolean(true)
    );
    assert_eq!(
        read(&mut client, b"LLN0$LG$second$LogEna", context),
        OwnedData::Boolean(false)
    );
    check_active_rebind_refusal(&mut client, context);
    if mode == "independent" {
        client = check_independent_controls(client, address, context);
    }
    if mode == "reconnect" {
        client.disconnect();
        drop(client);
        client =
            IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
                .unwrap();
        assert_eq!(
            read(&mut client, b"LLN0$LG$first$LogEna", context),
            OwnedData::Boolean(true)
        );
    }
    assert!(write(&mut client, "LogEna", Data::Boolean(false), context));
    assert!(write(&mut client, "IntgPd", Data::Unsigned(25), context));
    assert_eq!(
        read(&mut client, b"LLN0$LG$first$IntgPd", context),
        OwnedData::Unsigned(25)
    );
    if mode == "rebind" {
        assert!(write(
            &mut client,
            "DatSet",
            Data::VisibleString(b"PeerLD0/LLN0$alternate"),
            context
        ));
        assert!(write(
            &mut client,
            "LogRef",
            Data::VisibleString(b"PeerLD0/LLN0$secondlog"),
            context
        ));
        assert_eq!(
            read(&mut client, b"LLN0$LG$first$LogRef", context),
            OwnedData::VisibleString(b"PeerLD0/LLN0$secondlog".to_vec())
        );
    }
    assert!(write(&mut client, "LogEna", Data::Boolean(true), context));
    if mode == "rebind" {
        client = check_rebound_reconnect(client, address, context);
    }
    assert!(write(&mut client, "LogEna", Data::Boolean(false), context));
    client.blocking().close(context).unwrap();
    println!(
        "PASS LCB {mode}: group/schema, independent controls, disable/edit/enable and reconnect/rebind"
    );
}

fn check_independent_controls(
    mut client: IedClient<StdTcpStream>,
    address: std::net::SocketAddr,
    context: OperationContext<'_>,
) -> IedClient<StdTcpStream> {
    for (field, value) in [
        ("DatSet", Data::VisibleString(b"PeerLD0/LLN0$alternate")),
        ("LogRef", Data::VisibleString(b"PeerLD0/LLN0$secondlog")),
        ("IntgPd", Data::Unsigned(37)),
        ("LogEna", Data::Boolean(true)),
    ] {
        assert!(write_control(&mut client, "second", field, value, context));
    }
    assert!(!write_control(
        &mut client,
        "second",
        "DatSet",
        Data::VisibleString(b"PeerLD0/LLN0$set"),
        context
    ));
    // First may change while second remains enabled, including sharing its original journal.
    assert!(write(&mut client, "LogEna", Data::Boolean(false), context));
    for (field, value) in [
        ("DatSet", Data::VisibleString(b"PeerLD0/LLN0$alternate")),
        ("LogRef", Data::VisibleString(b"PeerLD0/LLN0$secondlog")),
        ("IntgPd", Data::Unsigned(19)),
        ("LogEna", Data::Boolean(true)),
    ] {
        assert!(write(&mut client, field, value, context));
    }
    check_independent_values(&mut client, context);
    client.disconnect();
    drop(client);
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    check_independent_values(&mut client, context);
    assert!(write(&mut client, "LogEna", Data::Boolean(false), context));
    assert_eq!(
        read(&mut client, b"LLN0$LG$second$LogEna", context),
        OwnedData::Boolean(true)
    );
    assert!(write_control(
        &mut client,
        "second",
        "LogEna",
        Data::Boolean(false),
        context
    ));
    for (field, value) in [
        ("DatSet", Data::VisibleString(b"PeerLD0/LLN0$set")),
        ("LogRef", Data::VisibleString(b"PeerLD0/LLN0$firstlog")),
        ("LogEna", Data::Boolean(true)),
    ] {
        assert!(write(&mut client, field, value, context));
    }
    client
}

fn check_independent_values(client: &mut IedClient<StdTcpStream>, context: OperationContext<'_>) {
    for (control, period) in [("first", 19), ("second", 37)] {
        for (field, expected) in [
            ("LogEna", OwnedData::Boolean(true)),
            (
                "DatSet",
                OwnedData::VisibleString(b"PeerLD0/LLN0$alternate".to_vec()),
            ),
            (
                "LogRef",
                OwnedData::VisibleString(b"PeerLD0/LLN0$secondlog".to_vec()),
            ),
            ("IntgPd", OwnedData::Unsigned(period)),
        ] {
            let item = format!("LLN0$LG${control}${field}");
            assert_eq!(read(client, item.as_bytes(), context), expected);
        }
    }
}

fn check_rebound_reconnect(
    mut client: IedClient<StdTcpStream>,
    address: std::net::SocketAddr,
    context: OperationContext<'_>,
) -> IedClient<StdTcpStream> {
    client.disconnect();
    drop(client);
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)
            .unwrap();
    for (field, value) in [
        (b"LLN0$LG$first$LogEna".as_slice(), OwnedData::Boolean(true)),
        (
            b"LLN0$LG$first$DatSet",
            OwnedData::VisibleString(b"PeerLD0/LLN0$alternate".to_vec()),
        ),
        (
            b"LLN0$LG$first$LogRef",
            OwnedData::VisibleString(b"PeerLD0/LLN0$secondlog".to_vec()),
        ),
        (b"LLN0$LG$first$IntgPd", OwnedData::Unsigned(25)),
        (b"LLN0$LG$second$LogEna", OwnedData::Boolean(false)),
    ] {
        assert_eq!(read(&mut client, field, context), value);
    }
    assert!(!write(
        &mut client,
        "LogRef",
        Data::VisibleString(b"PeerLD0/LLN0$firstlog"),
        context
    ));
    assert_eq!(
        read(&mut client, b"LLN0$LG$first$LogRef", context),
        OwnedData::VisibleString(b"PeerLD0/LLN0$secondlog".to_vec())
    );
    assert!(write(&mut client, "LogEna", Data::Boolean(false), context));
    for (field, value) in [
        ("DatSet", b"PeerLD0/LLN0$set".as_slice()),
        ("LogRef", b"PeerLD0/LLN0$firstlog".as_slice()),
    ] {
        assert!(write(
            &mut client,
            field,
            Data::VisibleString(value),
            context
        ));
        let item = format!("LLN0$LG$first${field}");
        assert_eq!(
            read(&mut client, item.as_bytes(), context),
            OwnedData::VisibleString(value.to_vec())
        );
    }
    assert!(write(&mut client, "LogEna", Data::Boolean(true), context));
    client
}

fn check_active_rebind_refusal(
    client: &mut IedClient<StdTcpStream>,
    context: OperationContext<'_>,
) {
    for (field, replacement, original) in [
        (
            "DatSet",
            b"PeerLD0/LLN0$alternate".as_slice(),
            b"PeerLD0/LLN0$set".as_slice(),
        ),
        (
            "LogRef",
            b"PeerLD0/LLN0$secondlog".as_slice(),
            b"PeerLD0/LLN0$firstlog".as_slice(),
        ),
    ] {
        assert!(!write(
            client,
            field,
            Data::VisibleString(replacement),
            context
        ));
        let item = format!("LLN0$LG$first${field}");
        assert_eq!(
            read(client, item.as_bytes(), context),
            OwnedData::VisibleString(original.to_vec())
        );
    }
    assert_eq!(
        read(client, b"LLN0$LG$first$LogEna", context),
        OwnedData::Boolean(true)
    );
}

fn check_schema(client: &mut IedClient<StdTcpStream>, context: OperationContext<'_>) {
    let group = read(client, b"LLN0$LG", context);
    let OwnedData::Structure(children) = &group else {
        panic!("LG structure")
    };
    assert_eq!(children.len(), 2);
    let id = client
        .mms_mut()
        .variable_attributes(
            name(b"LLN0$LG"),
            TypeLimits::default(),
            context.deadline_ms(),
        )
        .unwrap();
    let MmsClientEvent::Service {
        invoke_id,
        result: ServiceResult::VariableAttributes(attributes),
    } = wait(client, context)
    else {
        panic!("LG schema")
    };
    assert_eq!(id, invoke_id);
    assert!(attributes.description.accepts_value(&group.as_borrowed()));
    let TypeDescription::Structure(controls) = attributes.description else {
        panic!("LG type")
    };
    let TypeDescription::Structure(fields) = &controls[0].description else {
        panic!("LCB type")
    };
    println!(
        "LCB FIELDS {:?}",
        fields.iter().map(|f| f.name.as_deref()).collect::<Vec<_>>()
    );
    assert_eq!(fields.len(), 9);
    let binding = openiec61850_mms::server::CallerMmsLcbBinding {
        domain: "PeerLD0",
        logical_node: "LLN0",
        name: "first",
        data_set: "PeerLD0/LLN0$set",
        log_reference: "PeerLD0/LLN0$firstlog",
    };
    let mut names = [[0; 64]; 11];
    let mapped = binding.metadata_names_into(&mut names).unwrap();
    for (field, name) in fields.iter().zip(&mapped[2..]) {
        let ObjectName::DomainSpecific { item_id, .. } = name else {
            panic!("mapped field")
        };
        assert_eq!(field.name.as_deref(), item_id.rsplit(|b| *b == b'$').next());
    }
}

#[path = "lcb_peer/owned.rs"]
mod owned;
