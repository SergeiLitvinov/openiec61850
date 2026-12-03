//! Explicit public-peer AlternateAccess and selected/named Write acceptance.
use openiec61850_mms::{
    IedClient,
    client::{MmsClientEvent, MmsClientState, ServiceResult},
    data::Data,
    ied::IedClientConfig,
    runner::{OwnedData, ReadResult},
    variable_access::{
        AlternateAccess, AlternateAccessBranch, AlternateAccessStep,
        DeleteNamedVariableListRequest, DeleteScope, NamedVariableListWithAccess, ObjectName,
        ReadRequest, VariableAccess, VariableAccessError, VariableAccessLimits,
        VariableSpecification, WriteRequest, WriteResult,
    },
};
use openiec61850_platform::{NeverCancel, OperationContext, StdTcpStream, SystemMonotonicClock};
use std::{net::SocketAddr, time::Duration};
type Client = IedClient<StdTcpStream>;
const VECTOR: &[u8] = b"GGIO1$SP$Settings$vector";
const PROFILE: &[u8] = b"GGIO1$SP$Settings$profile";
const BANKS: &[u8] = b"GGIO1$SP$Settings$banks";
#[cfg(feature = "scl")]
#[path = "selected_peer/projection.rs"]
mod projection;
fn spec(
    item: &'static [u8],
    access: Option<AlternateAccess<'static>>,
) -> VariableSpecification<'static> {
    VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"PeerLD0",
            item_id: item,
        },
        alternate_access: access,
    }
}
fn variables(items: Vec<VariableSpecification<'static>>) -> VariableAccess<'static> {
    VariableAccess::ListOfVariableSpecifications(items)
}
fn event(c: &mut Client, ctx: OperationContext<'_>) -> MmsClientEvent {
    loop {
        match c.poll(ctx, ctx.now_ms()).unwrap() {
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
            e => {
                assert_eq!(c.state(), MmsClientState::Ready);
                return e;
            }
        }
    }
}
fn read(c: &mut Client, ctx: OperationContext<'_>, vars: VariableAccess<'_>) -> Vec<ReadResult> {
    let id = c
        .mms_mut()
        .read(
            &ReadRequest {
                specification_with_result: false,
                variables: vars,
            },
            VariableAccessLimits::default(),
            ctx.deadline_ms(),
        )
        .unwrap();
    let MmsClientEvent::Read { invoke_id, results } = event(c, ctx) else {
        panic!("expected correlated Read")
    };
    assert_eq!(invoke_id, id);
    results
}
fn write(
    c: &mut Client,
    ctx: OperationContext<'_>,
    vars: VariableAccess<'_>,
    values: Vec<Data<'_>>,
) -> Vec<WriteResult> {
    let id = c
        .mms_mut()
        .write(
            &WriteRequest {
                variables: vars,
                values,
            },
            VariableAccessLimits::default(),
            ctx.deadline_ms(),
        )
        .unwrap();
    let MmsClientEvent::Write { invoke_id, results } = event(c, ctx) else {
        panic!("expected correlated Write")
    };
    assert_eq!(invoke_id, id);
    results
}
fn service(c: &mut Client, ctx: OperationContext<'_>, id: u32) -> ServiceResult {
    let e = event(c, ctx);
    let MmsClientEvent::Service { invoke_id, result } = e else {
        panic!("expected correlated service, got {e:?}")
    };
    assert_eq!(invoke_id, id);
    result
}
fn integer(n: i64) -> ReadResult {
    ReadResult::Success(OwnedData::Integer(n))
}
fn array(values: &[i64]) -> ReadResult {
    ReadResult::Success(OwnedData::Array(
        values.iter().map(|n| OwnedData::Integer(*n)).collect(),
    ))
}
fn branches() -> AlternateAccess<'static> {
    AlternateAccess::Branches(vec![
        AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(1)]),
        AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(3)]),
    ])
}
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn named(c: &mut Client, ctx: OperationContext<'_>, mode: &str) {
    let name = if mode.starts_with("association-") {
        ObjectName::AssociationSpecific(b"selected")
    } else {
        ObjectName::DomainSpecific {
            domain_id: b"PeerLD0",
            item_id: b"GGIO1$selected",
        }
    };
    let whole = mode.ends_with("whole");
    let recovery = mode.ends_with("recovery");
    let hybrid = mode.ends_with("hybrid");
    let nested = mode.ends_with("array") || recovery;
    let multiple = mode.ends_with("named-branches");
    let members = if multiple {
        vec![spec(VECTOR, Some(branches()))]
    } else if whole {
        vec![spec(VECTOR, None), spec(PROFILE, None)]
    } else {
        vec![
            spec(VECTOR, Some(AlternateAccess::Index(1))),
            if hybrid {
                spec(PROFILE, None)
            } else if nested {
                spec(
                    BANKS,
                    Some(AlternateAccess::Path(vec![
                        AlternateAccessStep::Index(1),
                        AlternateAccessStep::Component(b"gain"),
                    ])),
                )
            } else {
                spec(PROFILE, Some(AlternateAccess::Component(b"gain")))
            },
        ]
    };
    let definition = NamedVariableListWithAccess {
        name,
        variables: members.clone(),
    };
    let id = c
        .mms_mut()
        .define_data_set(&definition, ctx.deadline_ms())
        .unwrap();
    if multiple || mode.ends_with("selected") {
        let result = event(c, ctx);
        let MmsClientEvent::Negative { invoke_id, result } = result else {
            panic!("expected refused selected list definition")
        };
        assert_eq!(invoke_id, id);
        let openiec61850_mms::runner::NegativeResponse::Service { error_class, .. } = result else {
            panic!("expected service error")
        };
        if multiple {
            // The pinned peer does not assign a specific cause for sibling selectors.
            println!(
                "MULTI-BRANCH DEFINE REFUSED {}/{}",
                error_class.class, error_class.value
            );
            let id = c
                .mms_mut()
                .data_set_attributes(name, ctx.deadline_ms())
                .unwrap();
            expect_access_error(c, ctx, id, 2);
        } else {
            assert_eq!((error_class.class, error_class.value), (12, 0));
        }
        return;
    }
    assert!(matches!(service(c, ctx, id), ServiceResult::DataSetDefined));
    let id = c
        .mms_mut()
        .data_set_attributes(name, ctx.deadline_ms())
        .unwrap();
    let ServiceResult::DataSetAttributes(attrs) = service(c, ctx, id) else {
        panic!("attributes")
    };
    assert_eq!(attrs.as_borrowed().variables, members);
    if hybrid {
        let replacement = Data::Structure(vec![Data::Integer(111), Data::Boolean(false)]);
        assert_eq!(
            write(
                c,
                ctx,
                VariableAccess::VariableListName(name),
                vec![Data::Integer(222), replacement]
            ),
            vec![WriteResult::Failure(7), WriteResult::Success]
        );
        assert_eq!(
            read(c, ctx, VariableAccess::VariableListName(name)),
            vec![
                integer(20),
                ReadResult::Success(OwnedData::Structure(vec![
                    OwnedData::Integer(111),
                    OwnedData::Boolean(false)
                ]))
            ]
        );
        delete_named(c, ctx, name);
        return;
    }
    let values = if whole {
        vec![
            Data::Array(vec![
                Data::Integer(11),
                Data::Integer(22),
                Data::Integer(33),
                Data::Integer(44),
            ]),
            Data::Structure(vec![Data::Integer(111), Data::Boolean(false)]),
        ]
    } else {
        vec![Data::Integer(222), Data::Integer(111)]
    };
    assert_eq!(
        write(c, ctx, VariableAccess::VariableListName(name), values),
        if whole {
            vec![WriteResult::Success; 2]
        } else {
            vec![WriteResult::Failure(7); 2]
        }
    );
    let observed = read(c, ctx, VariableAccess::VariableListName(name));
    let expected = if whole {
        vec![
            array(&[11, 22, 33, 44]),
            ReadResult::Success(OwnedData::Structure(vec![
                OwnedData::Integer(111),
                OwnedData::Boolean(false),
            ])),
        ]
    } else {
        vec![integer(20), integer(200)]
    };
    assert_eq!(observed, expected);
    if recovery {
        // The peer uses only the first branch. Reverse the order so an implementation
        // that sorts indexes or updates every branch produces a different parent.
        let reversed = AlternateAccess::Branches(vec![
            AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(3)]),
            AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(1)]),
        ]);
        let selected = variables(vec![spec(VECTOR, Some(reversed))]);
        assert_eq!(read(c, ctx, selected.clone()), vec![integer(40)]);
        assert_eq!(
            write(c, ctx, selected, vec![Data::Integer(444)]),
            vec![WriteResult::Success]
        );
        assert_eq!(
            read(c, ctx, variables(vec![spec(VECTOR, None)])),
            vec![array(&[10, 20, 30, 444])]
        );
        // Explicitly address each member and reuse the original list on this association.
        assert_eq!(
            write(
                c,
                ctx,
                variables(members),
                vec![Data::Integer(222), Data::Integer(111)]
            ),
            vec![WriteResult::Success; 2]
        );
        assert_eq!(
            read(c, ctx, VariableAccess::VariableListName(name)),
            vec![integer(222), integer(111)]
        );
    }
    delete_named(c, ctx, name);
}
fn delete_named(c: &mut Client, ctx: OperationContext<'_>, name: ObjectName<'_>) {
    let id = c
        .mms_mut()
        .delete_data_sets(
            &DeleteNamedVariableListRequest {
                scope: DeleteScope::Specific,
                names: vec![name],
                domain: None,
            },
            ctx.deadline_ms(),
        )
        .unwrap();
    let ServiceResult::DataSetsDeleted(deleted) = service(c, ctx, id) else {
        panic!("deletion")
    };
    assert_eq!((deleted.number_matched, deleted.number_deleted), (1, 1));
}
fn selection(mode: &str) -> (&'static [u8], AlternateAccess<'static>) {
    match mode {
        "read-index" | "write-index" => (VECTOR, AlternateAccess::Index(1)),
        "read-range" | "write-range" | "write-short-range" => (
            VECTOR,
            AlternateAccess::IndexRange {
                low_index: 1,
                number_of_elements: 2,
            },
        ),
        "read-component" | "write-component" => (PROFILE, AlternateAccess::Component(b"gain")),
        "read-path" | "write-path" => (
            BANKS,
            AlternateAccess::Path(vec![
                AlternateAccessStep::Index(1),
                AlternateAccessStep::Component(b"gain"),
            ]),
        ),
        "read-invalid-index" => (VECTOR, AlternateAccess::Index(4)),
        "read-all" => (VECTOR, AlternateAccess::AllElements),
        "read-branches" | "write-branches-scalar" | "write-branches-structure" => {
            (VECTOR, branches())
        }
        "read-named-branch" => (
            VECTOR,
            AlternateAccess::Branches(vec![AlternateAccessBranch::Named {
                component_name: b"result",
                path: vec![AlternateAccessStep::Index(1)],
            }]),
        ),
        _ => panic!("unknown mode {mode}"),
    }
}
fn refuse_short_range(c: &mut Client, ctx: OperationContext<'_>) {
    let request = WriteRequest {
        variables: variables(vec![spec(
            VECTOR,
            Some(AlternateAccess::IndexRange {
                low_index: 1,
                number_of_elements: 2,
            }),
        )]),
        values: vec![Data::Array(vec![Data::Integer(222)])],
    };
    let failure = c
        .mms_mut()
        .write(&request, VariableAccessLimits::default(), ctx.deadline_ms())
        .unwrap_err();
    assert!(matches!(
        failure,
        openiec61850_mms::client::MmsClientError::Protocol(
            openiec61850_mms::runner::MmsRunnerError::VariableAccess(
                VariableAccessError::WriteSelectionShapeMismatch { member: 0 }
            )
        )
    ));
    assert_eq!(c.state(), MmsClientState::Ready);
}
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn execute(c: &mut Client, ctx: OperationContext<'_>, mode: &str) {
    #[cfg(feature = "scl")]
    if mode == "protection-signals" {
        use openiec61850_scl::{
            information_model::sto_protection_snapshot,
            instance_model,
            model::DocumentKind,
            version::{CompatibilityPolicy, SclEdition},
        };
        let model = instance_model::generate(
            include_bytes!("../../openiec61850-scl/tests/fixtures/v1/protection-signals.cid"),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let snapshot = sto_protection_snapshot(&model, 1, "Str").unwrap().unwrap();
        let mut expected = Vec::new();
        for signal in [
            &snapshot.signals.general,
            snapshot.signals.phases[2].as_ref().unwrap(),
        ] {
            expected.push(ReadResult::Success(OwnedData::Boolean(
                signal.active.unwrap(),
            )));
            let ordinal = signal
                .direction
                .as_ref()
                .unwrap()
                .selected
                .as_ref()
                .unwrap()
                .ordinal;
            expected.push(integer(i64::from(ordinal)));
        }
        let bits = openiec61850_scl::lexical::SclBitString::from_lexical(
            "Quality",
            Some(snapshot.quality_time.quality_bits.unwrap()),
        )
        .unwrap();
        expected.push(ReadResult::Success(OwnedData::BitString {
            unused_bits: bits.unused_bits(),
            bytes: bits.bytes().to_vec(),
        }));
        expected.push(ReadResult::Success(OwnedData::UtcTime(
            snapshot.quality_time.timestamp.unwrap().to_vec(),
        )));
        let fields: &[&[u8]] = &[
            b"RAGS1$ST$Str$general",
            b"RAGS1$ST$Str$dirGeneral",
            b"RAGS1$ST$Str$phsC",
            b"RAGS1$ST$Str$dirPhsC",
            b"RAGS1$ST$Str$q",
            b"RAGS1$ST$Str$t",
        ];
        assert_eq!(
            read(
                c,
                ctx,
                variables(fields.iter().map(|field| spec(field, None)).collect())
            ),
            expected
        );
        return;
    }
    #[cfg(feature = "scl")]
    if mode.starts_with("projection-") {
        projection::run(c, ctx, mode);
        return;
    }
    if mode.starts_with("domain-") || mode.starts_with("association-") {
        named(c, ctx, mode);
        return;
    }
    if mode == "read-mixed" {
        assert_eq!(
            read(
                c,
                ctx,
                variables(vec![
                    spec(VECTOR, Some(AlternateAccess::Index(2))),
                    spec(b"missing", None),
                    spec(PROFILE, Some(AlternateAccess::Component(b"enabled")))
                ])
            ),
            vec![
                integer(30),
                ReadResult::Failure(10),
                ReadResult::Success(OwnedData::Boolean(true))
            ]
        );
        return;
    }
    if mode == "write-mixed" {
        assert_eq!(
            write(
                c,
                ctx,
                variables(vec![
                    spec(VECTOR, Some(AlternateAccess::Index(0))),
                    spec(b"missing", None),
                    spec(VECTOR, Some(AlternateAccess::Index(2)))
                ]),
                vec![Data::Integer(111), Data::Integer(222), Data::Integer(333)]
            ),
            vec![
                WriteResult::Success,
                WriteResult::Failure(10),
                WriteResult::Success
            ]
        );
        return;
    }
    if mode == "write-short-range" {
        refuse_short_range(c, ctx);
        return;
    }
    let (root, access) = selection(mode);
    let vars = variables(vec![spec(root, Some(access))]);
    if mode.starts_with("read-") {
        let expected = match mode {
            "read-index" | "read-branches" => integer(20),
            "read-range" => array(&[20, 30]),
            "read-component" => integer(7),
            "read-path" => integer(200),
            "read-invalid-index" | "read-all" | "read-named-branch" => ReadResult::Failure(10),
            _ => panic!("unsupported"),
        };
        assert_eq!(read(c, ctx, vars), vec![expected]);
    } else {
        let (value, expected) = match mode {
            "write-index" | "write-path" | "write-branches-scalar" => {
                (Data::Integer(222), WriteResult::Success)
            }
            "write-component" => (Data::Integer(111), WriteResult::Success),
            "write-range" => (
                Data::Array(vec![Data::Integer(222), Data::Integer(333)]),
                WriteResult::Success,
            ),
            "write-short-range" => (
                Data::Array(vec![Data::Integer(222)]),
                WriteResult::Failure(7),
            ),
            "write-branches-structure" => (
                Data::Structure(vec![Data::Integer(222), Data::Integer(444)]),
                WriteResult::Failure(11),
            ),
            _ => panic!("unsupported"),
        };
        assert_eq!(write(c, ctx, vars, vec![value]), vec![expected]);
    }
}
#[test]
#[ignore = "requires the explicit clean pinned public-peer supervisor"]
fn selected_public_peer_workflow() {
    let address: SocketAddr = std::env::var("OPENIEC_SELECTED_PEER")
        .expect("supervisor address")
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mode = std::env::var("OPENIEC_SELECTED_MODE").expect("supervisor mode");
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(15_000, &clock, &NeverCancel);
    let mut c =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), ctx).unwrap();
    let initial = read(&mut c, ctx, variables(vec![spec(VECTOR, None)]));
    assert_eq!(initial, vec![array(&[10, 20, 30, 40])]);
    execute(&mut c, ctx, &mode);
    assert_eq!(c.state(), MmsClientState::Ready);
    let mut expected = vec![10, 20, 30, 40];
    if mode == "write-index" || mode == "write-branches-scalar" {
        expected[1] = 222;
    }
    if mode.ends_with("named-recovery") {
        expected = vec![10, 222, 30, 444];
    }
    if mode == "write-range" {
        expected[1] = 222;
        expected[2] = 333;
    }
    if mode == "write-mixed" {
        expected[0] = 111;
        expected[2] = 333;
    }
    if mode.ends_with("named-whole") {
        expected = vec![11, 22, 33, 44];
    }
    assert_eq!(
        read(&mut c, ctx, variables(vec![spec(VECTOR, None)])),
        vec![array(&expected)]
    );
    c.blocking().close(ctx).unwrap();
    println!("SELECTED CLIENT PASS mode={mode} original=1 correlated=1 whole_readback=1 release=1");
}
fn expect_access_error(c: &mut Client, ctx: OperationContext<'_>, id: u32, code: i64) {
    let MmsClientEvent::Negative {
        invoke_id,
        result: openiec61850_mms::runner::NegativeResponse::Service { error_class, .. },
    } = event(c, ctx)
    else {
        panic!("expected access error 7/{code}");
    };
    assert_eq!(
        (invoke_id, error_class.class, error_class.value),
        (id, 7, code)
    );
}

#[test]
#[ignore = "requires independent Go MMS server; run independent-selected-peer-test.py"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn independent_selected_workflow() {
    let addr: SocketAddr = std::env::var("OPENIEC_SELECTED_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(15000, &clock, &NeverCancel);
    let mut c =
        IedClient::connect_unsecured_blocking(addr, IedClientConfig::default(), ctx).unwrap();
    let sigma = std::env::var("OPENIEC_SELECTED_MODE").unwrap() == "sigma";
    let name = ObjectName::DomainSpecific {
        domain_id: b"PeerLD0",
        item_id: b"SELECTED",
    };
    let item: &[u8] = if sigma { b"point" } else { b"vector" };
    let parent = || variables(vec![spec(item, None)]);
    let before = read(&mut c, ctx, parent());
    let members = if sigma {
        vec![spec(
            item,
            Some(AlternateAccess::Branches(
                [b"Flags" as &[u8], b"Value"]
                    .into_iter()
                    .map(|field| {
                        AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Component(field)])
                    })
                    .collect(),
            )),
        )]
    } else {
        assert_eq!(before, vec![array(&[10, 20, 30, 40])]);
        let req = ReadRequest {
            specification_with_result: false,
            variables: variables(vec![spec(item, Some(branches()))]),
        };
        let id = c
            .mms_mut()
            .read(&req, VariableAccessLimits::default(), ctx.deadline_ms())
            .unwrap();
        expect_access_error(&mut c, ctx, id, 1);
        for list_name in [name, ObjectName::AssociationSpecific(b"SELECTED")] {
            let definition = NamedVariableListWithAccess {
                name: list_name,
                variables: vec![
                    spec(item, Some(AlternateAccess::Index(0))),
                    spec(item, Some(branches())),
                ],
            };
            let id = c
                .mms_mut()
                .define_data_set(&definition, ctx.deadline_ms())
                .unwrap();
            expect_access_error(&mut c, ctx, id, 1);
            let id = c
                .mms_mut()
                .data_set_attributes(list_name, ctx.deadline_ms())
                .unwrap();
            expect_access_error(&mut c, ctx, id, 2);
            assert_eq!(read(&mut c, ctx, parent()), before);
        }
        [3, 1]
            .into_iter()
            .map(|i| spec(item, Some(AlternateAccess::Index(i))))
            .collect()
    };
    let definition = NamedVariableListWithAccess {
        name,
        variables: members.clone(),
    };
    let id = c
        .mms_mut()
        .define_data_set(&definition, ctx.deadline_ms())
        .unwrap();
    assert!(matches!(
        service(&mut c, ctx, id),
        ServiceResult::DataSetDefined
    ));
    let id = c
        .mms_mut()
        .data_set_attributes(name, ctx.deadline_ms())
        .unwrap();
    let ServiceResult::DataSetAttributes(attrs) = service(&mut c, ctx, id) else {
        panic!("missing list attributes")
    };
    assert_eq!(attrs.as_borrowed().variables, members);
    let list = || VariableAccess::VariableListName(name);
    if sigma {
        let [ReadResult::Success(OwnedData::Structure(fields))] = before.as_slice() else {
            panic!("expected structured point; {before:?}")
        };
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0], OwnedData::Integer(314));
        assert!(matches!(fields[1], OwnedData::BitString { .. }));
        let projected = OwnedData::Structure(vec![fields[1].clone(), fields[0].clone()]);
        assert_eq!(
            read(&mut c, ctx, list()),
            vec![ReadResult::Success(projected)]
        );
        assert_eq!(
            write(
                &mut c,
                ctx,
                list(),
                vec![Data::Structure(vec![
                    fields[1].as_borrowed(),
                    Data::Integer(99)
                ])]
            ),
            vec![WriteResult::Failure(3)]
        );
        assert_eq!(read(&mut c, ctx, parent()), before);
    } else {
        assert_eq!(read(&mut c, ctx, list()), vec![integer(40), integer(20)]);
        assert_eq!(
            write(
                &mut c,
                ctx,
                list(),
                vec![Data::Integer(444), Data::Integer(222)]
            ),
            vec![WriteResult::Success; 2]
        );
        assert_eq!(read(&mut c, ctx, list()), vec![integer(444), integer(222)]);
        assert_eq!(
            read(&mut c, ctx, parent()),
            vec![array(&[10, 222, 30, 444])]
        );
    }
    delete_named(&mut c, ctx, name);
    c.blocking().close(ctx).unwrap();
}

/// Acceptance probe for a disposable writable array in a loopback MMS server.
#[test]
#[ignore = "requires a writable LD0/LLN0$MX$values array and dynamic domain lists"]
fn writable_named_branch_peer() {
    let addr: SocketAddr = std::env::var("OPENIEC_SELECTED_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(15000, &clock, &NeverCancel);
    let mut c =
        IedClient::connect_unsecured_blocking(addr, IedClientConfig::default(), ctx).unwrap();
    let parent = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$MX$values",
    };
    // Use a logical-node-qualified DataSet name so IEC servers can resolve
    // the owner before they evaluate the member's AlternateAccess.
    let list = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$branches",
    };
    let whole = || {
        variables(vec![VariableSpecification {
            name: parent,
            alternate_access: None,
        }])
    };
    assert_eq!(read(&mut c, ctx, whole()), vec![array(&[1, 2, 3])]);
    let member = VariableSpecification {
        name: parent,
        alternate_access: Some(AlternateAccess::Branches(vec![
            AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(2)]),
            AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(0)]),
        ])),
    };
    let definition = NamedVariableListWithAccess {
        name: list,
        variables: vec![member],
    };
    let id = c
        .mms_mut()
        .define_data_set(&definition, ctx.deadline_ms())
        .unwrap();
    assert!(matches!(
        service(&mut c, ctx, id),
        ServiceResult::DataSetDefined
    ));
    let id = c
        .mms_mut()
        .data_set_attributes(list, ctx.deadline_ms())
        .unwrap();
    let ServiceResult::DataSetAttributes(attributes) = service(&mut c, ctx, id) else {
        panic!("missing DataSet attributes");
    };
    assert_eq!(attributes.as_borrowed().variables, definition.variables);
    let named = VariableAccess::VariableListName(list);
    let projected = |last, first| {
        vec![ReadResult::Success(OwnedData::Structure(vec![
            OwnedData::Integer(last),
            OwnedData::Integer(first),
        ]))]
    };
    assert_eq!(read(&mut c, ctx, named.clone()), projected(3, 1));
    for (last, first) in [(9, 7), (3, 1)] {
        assert_eq!(
            write(
                &mut c,
                ctx,
                named.clone(),
                vec![Data::Structure(vec![
                    Data::Integer(last),
                    Data::Integer(first),
                ])]
            ),
            vec![WriteResult::Success]
        );
        assert_eq!(read(&mut c, ctx, named.clone()), projected(last, first));
        assert_eq!(read(&mut c, ctx, whole()), vec![array(&[first, 2, last])]);
    }
    delete_named(&mut c, ctx, list);
    c.blocking().close(ctx).unwrap();
}

#[test]
#[ignore = "requires open61850 0.9.29 static named-list fixture"]
fn open61850_static_list_and_dynamic_rejection() {
    use openiec61850_mms::runner::NegativeResponse;
    let addr: SocketAddr = std::env::var("OPENIEC_SELECTED_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(15000, &clock, &NeverCancel);
    let mut c =
        IedClient::connect_unsecured_blocking(addr, IedClientConfig::default(), ctx).unwrap();
    let parent = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$SP$values",
    };
    let list = VariableAccess::VariableListName(ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"whole",
    });
    assert_eq!(read(&mut c, ctx, list.clone()), vec![array(&[1, 2, 3])]);
    let definition = NamedVariableListWithAccess {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"branches",
        },
        variables: vec![VariableSpecification {
            name: parent,
            alternate_access: Some(AlternateAccess::Branches(
                [2, 0]
                    .map(|i| AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(i)]))
                    .into(),
            )),
        }],
    };
    let id = c
        .mms_mut()
        .define_data_set(&definition, ctx.deadline_ms())
        .unwrap();
    let MmsClientEvent::Negative {
        invoke_id,
        result: NegativeResponse::Rejected(reject),
    } = event(&mut c, ctx)
    else {
        panic!("expected DefineNamedVariableList reject")
    };
    assert_eq!(invoke_id, id);
    assert_eq!((reject.pdu_type, reject.value), (1, 1));
    for values in [[7, 2, 9], [1, 2, 3]] {
        let data = Data::Array(values.into_iter().map(Data::Integer).collect());
        assert_eq!(
            write(&mut c, ctx, list.clone(), vec![data]),
            vec![WriteResult::Success]
        );
        assert_eq!(
            read(
                &mut c,
                ctx,
                variables(vec![VariableSpecification {
                    name: parent,
                    alternate_access: None,
                }])
            ),
            vec![array(&values)]
        );
    }
    // This peer closes TCP after ConcludeResponse, before ACSE release.
    use openiec61850_mms::{
        client::MmsClientError,
        connection::{ClientCloseError, MmsConnectionError, MmsPumpStatus},
        ied::IedError,
    };
    let Err(IedError::Client(MmsClientError::Close(close))) = c.blocking().close(ctx) else {
        panic!("expected early transport closure during release");
    };
    match close {
        ClientCloseError::Unexpected(status) => assert_eq!(*status, MmsPumpStatus::EndOfStream),
        ClientCloseError::Connection(MmsConnectionError::Framing(
            openiec61850_osi::TpktStreamError::Transport(error),
        )) => assert_eq!(
            error.kind(),
            openiec61850_platform::TcpErrorKind::ConnectionLost
        ),
        other => panic!("unexpected close error: {other:?}"),
    }
}

#[cfg(feature = "scl")]
#[test]
#[ignore = "requires pinned upstream MHAI server"]
#[allow(
    clippy::cast_precision_loss,
    clippy::too_many_lines,
    reason = "Approximate measurement. Keep the ordered steps together"
)]
fn mhai_directory_and_named_read() {
    use openiec61850_mms::ied::{scl_members::SclDataSetMembership, scl_values::ProjectionStage};
    use openiec61850_scl::{
        engineering::EngineeringDocument,
        model::DocumentKind,
        version::{CompatibilityPolicy, SclEdition},
    };
    let cid = std::fs::read(
        ".standards/upstream/libiec61850/examples/server_example_complex_array/mhai_array.cid",
    )
    .unwrap();
    let graph = EngineeringDocument::parse(
        &cid,
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition1),
        Default::default(),
    )
    .unwrap();
    let set = graph
        .data_sets
        .iter()
        .position(|set| set.name == "TestMHAI")
        .unwrap();
    let membership =
        SclDataSetMembership::from_document(&graph, set, Default::default(), &mut || false)
            .unwrap();
    let address: SocketAddr = std::env::var("OPENIEC_SELECTED_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let clock = SystemMonotonicClock::new();
    let ctx = OperationContext::new(15000, &clock, &NeverCancel);
    let mut client =
        IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), ctx).unwrap();
    let name = ObjectName::DomainSpecific {
        domain_id: b"testComplexArray",
        item_id: b"MHAI1$TestMHAI",
    };
    let id = client
        .mms_mut()
        .data_set_attributes(name, ctx.deadline_ms())
        .unwrap();
    let ServiceResult::DataSetAttributes(attrs) = service(&mut client, ctx, id) else {
        panic!("directory")
    };
    membership
        .check(&attrs, ProjectionStage::MembersBefore)
        .unwrap();
    let columns = read(&mut client, ctx, VariableAccess::VariableListName(name));
    assert_eq!(columns.len(), 5);
    for (column, (result, depth)) in columns.iter().zip([3, 3, 2, 1, 0]).enumerate() {
        let ReadResult::Success(root_value) = result else {
            panic!("column {column}: {result:?}")
        };
        let mut value = root_value;
        for _ in 0..depth {
            let OwnedData::Structure(fields) = value else {
                panic!("column {column}: {value:?}")
            };
            value = &fields[0];
        }
        let OwnedData::FloatingPoint(bytes) = value else {
            panic!("column {column}: {value:?}")
        };
        assert_eq!(bytes[0], 8);
        assert_eq!(
            f32::from_be_bytes(bytes[1..].try_into().unwrap()),
            207.0 + column as f32
        );
    }
    let mut changed = Vec::new();
    for result in &columns {
        let ReadResult::Success(mut data) = result.clone() else {
            panic!("missing column")
        };
        let mut leaf = &mut data;
        while let OwnedData::Structure(fields) = leaf {
            leaf = &mut fields[0];
        }
        let OwnedData::FloatingPoint(bytes) = leaf else {
            panic!("expected magnitude")
        };
        bytes[1..].copy_from_slice(&987.0f32.to_be_bytes());
        changed.push(data);
    }
    let outcome = write(
        &mut client,
        ctx,
        VariableAccess::VariableListName(name),
        changed.iter().map(OwnedData::as_borrowed).collect(),
    );
    assert_eq!(outcome, vec![WriteResult::Failure(7); 5]);
    assert_eq!(
        read(&mut client, ctx, VariableAccess::VariableListName(name)),
        columns
    );

    let domain_name = |item_id| ObjectName::DomainSpecific {
        domain_id: b"testComplexArray",
        item_id,
    };
    let config = domain_name(b"MHAI1$Config");
    let members: Vec<_> = [b"MHAI1$CF$HA$numHar".as_slice(), b"MHAI1$CF$HA$numCyc"]
        .into_iter()
        .map(|field| VariableSpecification {
            name: domain_name(field),
            alternate_access: None,
        })
        .collect();
    let definition = NamedVariableListWithAccess {
        name: config,
        variables: members.clone(),
    };
    let id = client
        .mms_mut()
        .define_data_set(&definition, ctx.deadline_ms())
        .unwrap();
    assert!(matches!(
        service(&mut client, ctx, id),
        ServiceResult::DataSetDefined
    ));
    let named = VariableAccess::VariableListName(config);
    let initial = vec![
        ReadResult::Success(OwnedData::Unsigned(16)),
        ReadResult::Success(OwnedData::Unsigned(3)),
    ];
    assert_eq!(read(&mut client, ctx, named.clone()), initial);
    for values in [[12, 4], [16, 3]] {
        assert_eq!(
            write(
                &mut client,
                ctx,
                named.clone(),
                values.into_iter().map(Data::Unsigned).collect()
            ),
            vec![WriteResult::Success; 2]
        );
        let expected: Vec<_> = values
            .into_iter()
            .map(|v| ReadResult::Success(OwnedData::Unsigned(v)))
            .collect();
        assert_eq!(read(&mut client, ctx, variables(members.clone())), expected);
        assert_eq!(read(&mut client, ctx, named.clone()), expected);
    }
    delete_named(&mut client, ctx, config);
    client.blocking().close(ctx).unwrap();
    println!("MHAI DIRECTORY PASS columns=5 indices=7..11 release=1");
}
