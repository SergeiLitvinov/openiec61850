//! End-to-end caller-owned discovery against the protected model/list service runtime.
use super::*;
use openiec61850_mms::server::*;
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one real caller-buffer handshake drives the protected runtime and client plan through all directory and schema requests"
)]
fn whole_plan_uses_same_protected_model_runtime_for_directory_and_metadata() {
    struct Policy;
    impl CallerMmsAccessPolicy for Policy {}
    impl CallerNamedListManagementPolicy for Policy {}
    impl CallerNamedListDirectoryPolicy for Policy {}
    impl CallerMmsModelDirectoryPolicy for Policy {
        fn authorize_model_directory(&mut self, r: CallerMmsModelDirectoryRequest<'_>) -> bool {
            assert_eq!(r.association, 7);
            true
        }
        fn authorize_model_directory_candidate(
            &mut self,
            _: CallerMmsModelDirectoryCandidate<'_>,
        ) -> bool {
            true
        }
        fn authorize_variable_attributes(
            &mut self,
            r: CallerMmsVariableAttributesAccess<'_>,
        ) -> bool {
            assert_eq!(r.request.association, 7);
            true
        }
    }
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let integer = BorrowedTypeDescription::Integer(16);
    let boolean = BorrowedTypeDescription::Boolean;
    let mut values = [[0x85, 1, 1, 0x55], [0x83, 1, 0xff, 0x55]];
    let [first, second] = &mut values;
    let mut rows = [
        CallerMmsVariable::new(
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"z",
            },
            CallerMmsValue::attach(
                first,
                3,
                Some(BorrowedType::from_node(&integer)),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            true,
        ),
        CallerMmsVariable::new(
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"a",
            },
            CallerMmsValue::attach(
                second,
                3,
                Some(BorrowedType::from_node(&boolean)),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            false,
        ),
    ];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut list_slots = [];
    let mut lists =
        CallerNamedListRegistry::attach(&mut list_slots, CallerNamedListLimits::default()).unwrap();
    let mut policy = Policy;
    let mut services = CallerMmsLocalDataServices::new(
        &mut model,
        &mut lists,
        7,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut [],
            write_results: &mut [],
        },
        CallerMmsDataServiceLimits {
            read: CallerMmsReadLimits {
                max_response_bytes: 128,
                ..CallerMmsReadLimits::default()
            },
            ..CallerMmsDataServiceLimits::default()
        },
    )
    .unwrap();
    let mut directory_indices = [usize::MAX; 2];
    let mut runtime = services.with_discovery(
        &mut directory_indices,
        CallerMmsDirectoryLimits {
            page: NameListLimits {
                max_identifiers: 1,
                ..NameListLimits::default()
            },
            max_response_bytes: 32,
            ..CallerMmsDirectoryLimits::default()
        },
    );
    let mut adapter = runtime.adapter();
    let mut name_slots = [CallerNameListSlot::EMPTY; 2];
    let mut name_bytes = [0x55; 8];
    let mut schema_bytes = [[0x55; 128]; 2];
    let mut schemas = schema_bytes
        .each_mut()
        .map(|bytes| CallerMmsSchemaSlot::new(bytes));
    let mut plan = CallerMmsDiscoveryPlan::new(
        names(
            ObjectScope::DomainSpecific(b"LD0"),
            &mut name_slots,
            &mut name_bytes,
        ),
        &mut schemas,
        limits(),
    )
    .unwrap();
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(1),
    )
    .unwrap();
    let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
    for expected in 1..=4 {
        assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), expected);
        let mut wire = drain_acse(session.acse_mut(), 1);
        assert!(matches!(
            super::super::super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .unwrap();
        assert!(matches!(
            event(&mut session, &mut drain(&mut right, 1)),
            BorrowedMmsEvent::Data(_)
        ));
        session.accept_response::<Infallible>(1).unwrap();
    }
    assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
    assert_eq!(session.usage().names.pages, 2);
    assert_eq!(session.usage().attributes, 2);
    drop(session);
    assert_eq!(
        plan.variable(0).unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"a"
        }
    );
    assert_eq!(
        plan.variable(0).unwrap().attributes.description.node(),
        boolean
    );
    assert_eq!(
        plan.variable(1).unwrap().name,
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"z"
        }
    );
    assert_eq!(
        plan.variable(1).unwrap().attributes.description.node(),
        integer
    );
}
