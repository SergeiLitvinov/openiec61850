//! Multi-client local TCP data-set lifecycle against the production dispatcher.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
#[path = "file_budgets.rs"]
mod file_budgets;
#[path = "journal_recovery.rs"]
mod journal_recovery;
use super::*;
use crate::authorization::{
    AuthenticationEvidence, AuthorizationDecision, AuthorizationDenyReason, AuthorizationPolicy,
    AuthorizationRequest, AuthorizationSubject, AuthorizedService,
};
use crate::data_set::{DataSetLimits, DataSetRegistry};
use crate::fixed_model::FixedVariable;
use openiec61850_mms::data::{Data, encode_data};
use openiec61850_mms::runner::{OwnedData, ReadResult};
use openiec61850_mms::services::{NameListLimits, ObjectScope};
use openiec61850_mms::variable_access::{
    AlternateAccess, DeleteNamedVariableListRequest, DeleteNamedVariableListResponse, ReadRequest,
    VariableAccess, VariableAccessLimits, WriteRequest, WriteResult,
};
use openiec61850_platform::StdTcpStream;

const VARIABLE: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD0",
    item_id: b"LLN0$MX$values",
};
const RESERVED: usize = 8 * 1024 * 1024;
const INVOKE: u32 = 7;

struct Peer {
    client: StdMmsConnection,
    id: ServerConnectionId,
}

struct Policy {
    read_only: Option<ServerConnectionId>,
    deny_lists: bool,
}
impl AuthorizationPolicy for Policy {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        if self.deny_lists
            && (request.service == AuthorizedService::DataSetManage
                || (request.service == AuthorizedService::Read
                    && matches!(request.object_reference, "$MMS/DataSet" | "$MMS/Identify")))
        {
            return AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny);
        }
        match request.service {
            AuthorizedService::Read
            | AuthorizedService::DataSetManage
            | AuthorizedService::FileRead => AuthorizationDecision::Permit,
            AuthorizedService::Write
                if self.read_only.map(ServerConnectionId::association_id)
                    != Some(request.subject.association) =>
            {
                AuthorizationDecision::Permit
            }
            _ => AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny),
        }
    }
}

struct Network {
    listener: StdMmsListener,
    admission: AdmissionController,
    set: MmsServerConnections<StdTcpStream>,
    model: FixedMmsModel,
    deadline: Instant,
    now: u64,
    authorized: bool,
    policy: Policy,
}

impl Network {
    fn new(authorized: bool) -> Self {
        let mut encoded_value = Vec::new();
        encode_data(
            &Data::Array(vec![Data::Integer(1), Data::Integer(2), Data::Integer(3)]),
            &mut encoded_value,
        )
        .unwrap();
        let mut model = FixedMmsModel::new_variables(
            b"test",
            b"data-sets",
            b"1",
            vec![FixedVariable {
                domain: b"LD0".to_vec(),
                item: b"LLN0$MX$values".to_vec(),
                encoded_value,
            }],
            FixedModelLimits::default(),
        )
        .unwrap();
        *model.data_sets_mut() = DataSetRegistry::new(DataSetLimits {
            max_dynamic_per_association: 1,
            max_total_members: 2,
            ..DataSetLimits::default()
        })
        .unwrap();
        Self {
            listener: StdMmsListener::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
            admission: AdmissionController::new(AdmissionLimits {
                max_connections: 2,
                max_handshakes: 2,
                max_buffered_octets: 2 * RESERVED,
            })
            .unwrap(),
            set: MmsServerConnections::new(NonZeroUsize::new(2).unwrap()),
            model,
            deadline: Instant::now() + Duration::from_secs(15),
            now: 1,
            authorized,
            policy: Policy {
                read_only: None,
                deny_lists: false,
            },
        }
    }

    fn checkpoint(&self) {
        assert!(
            Instant::now() < self.deadline,
            "multi-client data-set TCP deadline"
        );
    }

    fn connect(&mut self) -> Peer {
        self.connect_with_limit(None)
    }

    fn connect_with_limit(&mut self, limit: Option<u32>) -> Peer {
        self.checkpoint();
        let mut runner = initiator_with_limit(limit);
        runner.begin::<TcpError>(None, None, Some(8)).unwrap();
        let client =
            StdMmsConnection::connect(self.listener.local_address().unwrap(), context(), runner)
                .unwrap();
        let id = self.accept_connection();
        let mut peer = Peer { client, id };
        assert!(matches!(self.event(&mut peer), MmsEvent::Associated(_)));
        peer
    }

    fn accept_connection(&mut self) -> ServerConnectionId {
        loop {
            self.checkpoint();
            match self
                .set
                .accept_with(&self.listener, &self.admission, RESERVED, 90, |_| {
                    Ok::<_, Infallible>(responder())
                })
                .unwrap()
            {
                ServerAccept::Accepted(id) => return id,
                ServerAccept::WouldBlock => std::thread::yield_now(),
                status @ ServerAccept::NotAccepting(_) => {
                    panic!("unexpected admission: {status:?}")
                }
            }
        }
    }

    fn pump(&mut self) {
        self.checkpoint();
        let poll = if self.authorized {
            self.set.poll_authorized(
                &mut self.model,
                context(),
                self.now,
                |id| AuthorizationSubject {
                    association: id.association_id(),
                    principal: None,
                    evidence: AuthenticationEvidence::default(),
                },
                &self.policy,
            )
        } else {
            self.set
                .poll_unsecured(&mut self.model, context(), self.now)
        }
        .unwrap();
        match poll {
            ServerPoll::Active {
                id,
                status:
                    MmsPumpStatus::Event(MmsEvent::AssociationRequested {
                        application_context,
                        authentication_present,
                        ..
                    }),
            } => {
                assert!(!authentication_present);
                assert_eq!(
                    application_context,
                    ObjectIdentifier::new(vec![1, 0, 9506, 2, 3]).unwrap()
                );
                let results = [1, 3].map(|_| ContextResult {
                    result: ContextResultKind::Acceptance,
                    transfer_syntax: Some(ObjectIdentifier::new(vec![2, 1, 1]).unwrap()),
                    provider_reason: None,
                });
                self.set
                    .connection_mut(id)
                    .unwrap()
                    .respond_association(
                        None,
                        None,
                        &results,
                        AssociateResponse {
                            application_context: &application_context,
                            result: AssociateResult::Accepted,
                            diagnostic: AssociateDiagnostic::User(0),
                            responding: None,
                            authentication: None,
                            application_context_names: &[],
                            implementation_information: None,
                            user_information: &[],
                        },
                    )
                    .unwrap();
            }
            ServerPoll::Active {
                id,
                status: MmsPumpStatus::Event(MmsEvent::ConcludeRequested),
            } => {
                self.set
                    .connection_mut(id)
                    .unwrap()
                    .runner_mut()
                    .respond_conclude::<TcpError>()
                    .unwrap();
            }
            ServerPoll::Active {
                id,
                status: MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. }),
            } => {
                self.set
                    .connection_mut(id)
                    .unwrap()
                    .runner_mut()
                    .respond_release::<TcpError>(None)
                    .unwrap();
            }
            ServerPoll::Active {
                status: MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock,
                ..
            }
            | ServerPoll::Empty
            | ServerPoll::Closed {
                reason: ConnectionClosed::EndOfStream,
                ..
            } => {}
            status => panic!("unexpected server result: {status:?}"),
        }
        std::thread::yield_now();
    }

    fn event(&mut self, peer: &mut Peer) -> MmsEvent {
        loop {
            self.checkpoint();
            match peer.client.pump(context(), 1).unwrap() {
                MmsPumpStatus::Event(event) => return event,
                MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
                status @ MmsPumpStatus::EndOfStream => {
                    panic!("unexpected client result: {status:?}")
                }
            }
            self.pump();
        }
    }

    fn data(&mut self, peer: &mut Peer) -> Vec<u8> {
        let MmsEvent::Data(data) = self.event(peer) else {
            panic!("expected service response");
        };
        data
    }

    fn finish_defines(&mut self, first: &mut Peer, second: &mut Peer) {
        let mut first_done = false;
        let mut second_done = false;
        while !(first_done && second_done) {
            self.checkpoint();
            // Poll both clients before the server so both requests can be on the wire.
            for (peer, done) in [
                (&mut *first, &mut first_done),
                (&mut *second, &mut second_done),
            ] {
                if *done {
                    continue;
                }
                match peer.client.pump(context(), 1).unwrap() {
                    MmsPumpStatus::Event(MmsEvent::Data(data)) => {
                        peer.client
                            .runner_mut()
                            .accept_define_data_set::<TcpError>(&data, 1)
                            .unwrap();
                        *done = true;
                    }
                    MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
                    status => panic!("unexpected concurrent Define: {status:?}"),
                }
            }
            self.pump();
        }
    }

    fn finish_define(&mut self, peer: &mut Peer) {
        let data = self.data(peer);
        peer.client
            .runner_mut()
            .accept_define_data_set::<TcpError>(&data, 1)
            .unwrap();
    }

    fn names(&mut self, peer: &mut Peer, scope: ObjectScope<'_>) -> Vec<Vec<u8>> {
        peer.client
            .runner_mut()
            .queue_data_set_names::<TcpError>(INVOKE, 90, scope, None)
            .unwrap();
        let data = self.data(peer);
        let page = peer
            .client
            .runner_mut()
            .accept_data_set_names::<TcpError>(&data, 1, NameListLimits::default())
            .unwrap();
        assert!(page.continue_after.is_none());
        page.identifiers
    }

    fn attributes(&mut self, peer: &mut Peer, list: ObjectName<'_>, index: u32) {
        peer.client
            .runner_mut()
            .queue_data_set_attributes::<TcpError>(INVOKE, 90, list)
            .unwrap();
        let data = self.data(peer);
        let attributes = peer
            .client
            .runner_mut()
            .accept_data_set_attributes::<TcpError>(&data, 1)
            .unwrap();
        assert!(attributes.deletable);
        assert_eq!(
            attributes.variables,
            [VariableSpecification {
                name: VARIABLE,
                alternate_access: Some(AlternateAccess::Index(index))
            }]
        );
    }

    fn read(&mut self, peer: &mut Peer, access: VariableAccess<'_>) -> OwnedData {
        peer.client
            .runner_mut()
            .queue_read::<TcpError>(
                INVOKE,
                90,
                &ReadRequest {
                    specification_with_result: false,
                    variables: access,
                },
                VariableAccessLimits::default(),
            )
            .unwrap();
        let data = self.data(peer);
        let results = peer
            .client
            .runner_mut()
            .accept_read_response::<TcpError>(&data, 1, VariableAccessLimits::default())
            .unwrap();
        let [ReadResult::Success(value)] = results.as_slice() else {
            panic!("unexpected read: {results:?}");
        };
        value.clone()
    }

    fn write(&mut self, peer: &mut Peer, list: ObjectName<'_>, value: i64) -> WriteResult {
        self.write_data(peer, list, Data::Integer(value))
    }
    fn write_data(
        &mut self,
        peer: &mut Peer,
        list: ObjectName<'_>,
        value: Data<'_>,
    ) -> WriteResult {
        Self::queue_write(peer, list, value);
        let data = self.data(peer);
        let results = peer
            .client
            .runner_mut()
            .accept_write_response::<TcpError>(&data, 1, VariableAccessLimits::default())
            .unwrap();
        assert_eq!(results.len(), 1);
        results[0]
    }

    fn assert_write_denied(&mut self, peer: &mut Peer, list: ObjectName<'_>, value: Data<'_>) {
        Self::queue_write(peer, list, value);
        let data = self.data(peer);
        let (id, negative) = peer
            .client
            .runner_mut()
            .accept_negative_response::<TcpError>(&data, 1)
            .unwrap();
        assert_eq!(id, INVOKE);
        assert!(matches!(
            negative,
            openiec61850_mms::runner::NegativeResponse::Service {
                error_class: openiec61850_mms::error_pdu::ErrorClass { class: 7, value: 3 },
                ..
            }
        ));
    }

    fn queue_write(peer: &mut Peer, list: ObjectName<'_>, value: Data<'_>) {
        peer.client
            .runner_mut()
            .queue_write::<TcpError>(
                INVOKE,
                90,
                &WriteRequest {
                    variables: VariableAccess::VariableListName(list),
                    values: vec![value],
                },
                VariableAccessLimits::default(),
            )
            .unwrap();
    }

    fn delete(&mut self, peer: &mut Peer, list: ObjectName<'_>, count: u32) {
        peer.client
            .runner_mut()
            .queue_delete_data_sets::<TcpError>(
                INVOKE,
                90,
                &DeleteNamedVariableListRequest {
                    names: vec![list],
                    ..DeleteNamedVariableListRequest::default()
                },
            )
            .unwrap();
        let data = self.data(peer);
        assert_eq!(
            peer.client
                .runner_mut()
                .accept_delete_data_sets::<TcpError>(&data, 1)
                .unwrap(),
            DeleteNamedVariableListResponse {
                number_matched: count,
                number_deleted: count
            }
        );
    }

    fn removed(&mut self, id: ServerConnectionId) {
        while self.set.connection_mut(id).is_some() {
            self.pump();
        }
        assert_eq!(
            self.model
                .data_sets_mut()
                .dynamic_references(id.association_id()),
            [] as [std::string::String; 0]
        );
    }

    fn release(&mut self, mut peer: Peer) {
        peer.client
            .runner_mut()
            .begin_release::<TcpError>(None)
            .unwrap();
        assert!(matches!(self.event(&mut peer), MmsEvent::Released));
        assert_eq!(
            peer.client.shutdown_write().unwrap(),
            MmsShutdownStatus::Shutdown
        );
        let mut eof = false;
        while !eof || self.set.connection_mut(peer.id).is_some() {
            self.checkpoint();
            match peer.client.pump(context(), 1).unwrap() {
                MmsPumpStatus::EndOfStream => eof = true,
                MmsPumpStatus::WouldBlock | MmsPumpStatus::Progress => {}
                status @ MmsPumpStatus::Event(_) => panic!("unexpected release: {status:?}"),
            }
            self.pump();
        }
        self.removed(peer.id);
    }
}

fn queue_define(peer: &mut Peer, list: ObjectName<'_>, index: u32) {
    peer.client
        .runner_mut()
        .queue_define_data_set::<TcpError>(
            INVOKE,
            90,
            &NamedVariableListWithAccess {
                name: list,
                variables: vec![VariableSpecification {
                    name: VARIABLE,
                    alternate_access: Some(AlternateAccess::Index(index)),
                }],
            },
        )
        .unwrap();
}

#[test]
fn two_client_data_set_lifecycle_in_all_wire_scopes() {
    for authorized in [false, true] {
        for (list, scope) in [
            (
                ObjectName::AssociationSpecific(b"shared"),
                ObjectScope::AssociationSpecific,
            ),
            (
                ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"shared",
                },
                ObjectScope::DomainSpecific(b"LD0"),
            ),
            (ObjectName::VmdSpecific(b"shared"), ObjectScope::VmdSpecific),
        ] {
            lifecycle(authorized, list, scope);
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "ordered live lifecycle proves isolation, cleanup and quota reuse"
)]
fn lifecycle(authorized: bool, list: ObjectName<'_>, scope: ObjectScope<'_>) {
    let mut network = Network::new(authorized);
    let mut first = network.connect();
    let mut second = network.connect();
    network.policy.read_only = Some(second.id);
    assert_eq!(network.admission.snapshot().connections, 2);
    assert_eq!(network.admission.snapshot().handshakes, 0);
    // Both requests are outstanding with the same invoke ID on separate associations.
    queue_define(&mut first, list, 0);
    queue_define(&mut second, list, 1);
    network.finish_defines(&mut first, &mut second);
    for (peer, index) in [(&mut first, 0), (&mut second, 1)] {
        assert_eq!(network.names(peer, scope), [b"shared".to_vec()]);
        network.attributes(peer, list, index);
    }
    assert_eq!(network.write(&mut first, list, 11), WriteResult::Success);
    assert_eq!(
        network.read(&mut second, VariableAccess::VariableListName(list)),
        OwnedData::Integer(2)
    );
    let second_value = if authorized { 2 } else { 22 };
    if authorized {
        network.assert_write_denied(&mut second, list, Data::Integer(22));
    } else {
        assert_eq!(network.write(&mut second, list, 22), WriteResult::Success);
    }
    assert_eq!(
        network.read(&mut first, VariableAccess::ListOfVariables(vec![VARIABLE])),
        OwnedData::Array(vec![
            OwnedData::Integer(11),
            OwnedData::Integer(second_value),
            OwnedData::Integer(3)
        ])
    );

    network.delete(&mut first, list, 1);
    assert_eq!(
        network.names(&mut first, scope),
        [] as [std::vec::Vec<u8>; 0]
    );
    assert_eq!(network.names(&mut second, scope), [b"shared".to_vec()]);
    network.attributes(&mut second, list, 1);
    queue_define(&mut first, list, 2);
    network.finish_define(&mut first);
    let old_id = first.id;
    drop(first); // Abrupt at ACSE level: no release exchange.
    network.removed(old_id);
    assert_eq!(network.admission.snapshot().connections, 1);
    assert_eq!(network.admission.snapshot().buffered_octets, RESERVED);
    assert_eq!(
        network
            .model
            .data_sets_mut()
            .dynamic_references(second.id.association_id())
            .len(),
        1
    );
    assert_eq!(
        network.read(&mut second, VariableAccess::VariableListName(list)),
        OwnedData::Integer(second_value)
    );

    let mut replacement = network.connect();
    assert_ne!(replacement.id, old_id);
    assert_eq!(
        network.names(&mut replacement, scope),
        [] as [std::vec::Vec<u8>; 0]
    );
    queue_define(&mut replacement, list, 0);
    network.finish_define(&mut replacement); // Succeeds only if the global member quota was released.
    assert_eq!(
        network.read(&mut replacement, VariableAccess::VariableListName(list)),
        OwnedData::Integer(11)
    );
    network.release(second); // A live owned definition must be removed by release/EOF cleanup.
    assert_eq!(network.admission.snapshot().connections, 1);
    network.attributes(&mut replacement, list, 0);
    network.delete(&mut replacement, list, 1);
    network.delete(&mut replacement, list, 0);
    assert_eq!(
        network.names(&mut replacement, scope),
        [] as [std::vec::Vec<u8>; 0]
    );
    network.release(replacement);
    assert!(network.set.is_empty());
    let quotas = network.admission.snapshot();
    assert_eq!(quotas.connections, 0);
    assert_eq!(quotas.handshakes, 0);
    assert_eq!(quotas.buffered_octets, 0);
}

#[test]
#[ignore = "requires the independent cB-Sigma client built by independent-selected-peer-test.py"]
fn independent_client_branch_write_over_tcp() {
    let mut client =
        std::process::Command::new(std::env::var_os("OPENIEC_SELECTED_CLIENT").unwrap());
    with_branch_peer(|address| client.arg(address).spawn().unwrap());
}

#[test]
#[ignore = "requires the compiled writable_named_branch_peer acceptance probe"]
fn writable_branch_probe_over_tcp() {
    with_branch_peer(|address| {
        std::process::Command::new(std::env::var_os("OPENIEC_BRANCH_PROBE").unwrap())
            .env("OPENIEC_SELECTED_PEER", address)
            .args([
                "--exact",
                "writable_named_branch_peer",
                "--ignored",
                "--nocapture",
            ])
            .spawn()
            .unwrap()
    });
}

fn with_branch_peer(spawn: impl FnOnce(String) -> std::process::Child) {
    let mut network = Network::new(true);
    network
        .model
        .set_branch_access_policy(crate::fixed_model::BranchAccessPolicy::OrderedStructure);
    let mut client = spawn(network.listener.local_address().unwrap().to_string());
    network.accept_connection();
    while !network.set.is_empty() {
        network.pump();
    }
    assert!(client.wait().unwrap().success());
    assert_eq!(network.admission.snapshot().connections, 0);
}

#[test]
fn experimental_branch_results_and_writes_over_tcp() {
    for list in [
        ObjectName::AssociationSpecific(b"branches"),
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"branches",
        },
        ObjectName::VmdSpecific(b"branches"),
    ] {
        check_branch_list_write(list);
    }
}

fn check_branch_list_write(list: ObjectName<'static>) {
    use crate::fixed_model::BranchAccessPolicy;
    use openiec61850_mms::variable_access::AlternateAccessBranch;
    let mut network = Network::new(true);
    let mut peer = network.connect();
    let access = AlternateAccess::Branches(vec![
        AlternateAccessBranch::Named {
            component_name: b"last",
            path: vec![openiec61850_mms::variable_access::AlternateAccessStep::Index(2)],
        },
        AlternateAccessBranch::Unnamed(vec![
            openiec61850_mms::variable_access::AlternateAccessStep::Index(0),
        ]),
    ]);
    let specification = VariableSpecification {
        name: VARIABLE,
        alternate_access: Some(access),
    };
    peer.client
        .runner_mut()
        .queue_define_data_set::<TcpError>(
            INVOKE,
            90,
            &NamedVariableListWithAccess {
                name: list,
                variables: vec![specification.clone()],
            },
        )
        .unwrap();
    network.finish_define(&mut peer);
    network
        .model
        .set_branch_access_policy(BranchAccessPolicy::OrderedStructure);
    let expected = OwnedData::Structure(vec![OwnedData::Integer(3), OwnedData::Integer(1)]);
    assert_eq!(
        network.read(&mut peer, VariableAccess::VariableListName(list)),
        expected
    );
    assert_eq!(
        network.read(
            &mut peer,
            VariableAccess::ListOfVariableSpecifications(vec![specification])
        ),
        expected
    );
    network.policy.read_only = Some(peer.id);
    let proposed = Data::Structure(vec![Data::Integer(9), Data::Integer(7)]);
    network.assert_write_denied(&mut peer, list, proposed.clone());
    assert_eq!(
        network.read(&mut peer, VariableAccess::VariableListName(list)),
        expected
    );
    network.policy.read_only = None;
    assert_eq!(
        network.write_data(&mut peer, list, proposed),
        WriteResult::Success
    );
    assert_eq!(
        network.read(&mut peer, VariableAccess::VariableListName(list)),
        OwnedData::Structure(vec![OwnedData::Integer(9), OwnedData::Integer(7)])
    );
    assert_eq!(
        network.read(&mut peer, VariableAccess::ListOfVariables(vec![VARIABLE])),
        OwnedData::Array(vec![
            OwnedData::Integer(7),
            OwnedData::Integer(2),
            OwnedData::Integer(9)
        ])
    );
    network.release(peer);
    assert_eq!(network.admission.snapshot().connections, 0);
}

#[test]
fn denied_services_preserve_live_association_and_named_list() {
    let mut network = Network::new(true);
    let mut peer = network.connect();
    let list = ObjectName::AssociationSpecific(b"retained");
    queue_define(&mut peer, list, 1);
    network.finish_define(&mut peer);
    network.policy.deny_lists = true;
    for service in [2, 11, 12, 13] {
        match service {
            2 => peer
                .client
                .runner_mut()
                .queue_identify::<TcpError>(INVOKE, 90)
                .unwrap(),
            11 => queue_define(&mut peer, ObjectName::AssociationSpecific(b"denied"), 0),
            12 => peer
                .client
                .runner_mut()
                .queue_data_set_attributes::<TcpError>(INVOKE, 90, list)
                .unwrap(),
            _ => peer
                .client
                .runner_mut()
                .queue_delete_data_sets::<TcpError>(
                    INVOKE,
                    90,
                    &DeleteNamedVariableListRequest {
                        names: vec![list],
                        ..DeleteNamedVariableListRequest::default()
                    },
                )
                .unwrap(),
        }
        let data = network.data(&mut peer);
        let (id, negative) = peer
            .client
            .runner_mut()
            .accept_negative_response::<TcpError>(&data, 1)
            .unwrap();
        assert_eq!(id, INVOKE);
        assert!(matches!(
            negative,
            openiec61850_mms::runner::NegativeResponse::Service {
                error_class: openiec61850_mms::error_pdu::ErrorClass { class: 7, value: 3 },
                ..
            }
        ));
        assert_eq!(
            network.read(&mut peer, VariableAccess::VariableListName(list)),
            OwnedData::Integer(2)
        );
    }
    network.policy.deny_lists = false;
    network.attributes(&mut peer, list, 1);
    assert_eq!(
        network.names(&mut peer, ObjectScope::AssociationSpecific),
        vec![b"retained".to_vec()]
    );
    network.release(peer);
}

#[test]
fn duplicate_and_full_registry_errors_preserve_live_connection_and_storage() {
    for authorized in [false, true] {
        let mut network = Network::new(authorized);
        let mut peer = network.connect();
        let retained = ObjectName::AssociationSpecific(b"retained");
        let replacement = ObjectName::AssociationSpecific(b"replacement");
        queue_define(&mut peer, retained, 1);
        network.finish_define(&mut peer);
        for (name, index, class, value) in [(retained, 0, 2, 5), (replacement, 0, 3, 4)] {
            queue_define(&mut peer, name, index);
            let response = network.data(&mut peer);
            let (id, negative) = peer
                .client
                .runner_mut()
                .accept_negative_response::<TcpError>(&response, 1)
                .unwrap();
            assert_eq!(id, INVOKE);
            let openiec61850_mms::runner::NegativeResponse::Service { error_class, .. } = negative
            else {
                panic!("expected service error")
            };
            assert_eq!((error_class.class, error_class.value), (class, value));
            assert_eq!(
                network.read(&mut peer, VariableAccess::VariableListName(retained)),
                OwnedData::Integer(2)
            );
        }
        network.delete(&mut peer, retained, 1);
        queue_define(&mut peer, replacement, 0);
        network.finish_define(&mut peer);
        assert_eq!(
            network.read(&mut peer, VariableAccess::VariableListName(replacement)),
            OwnedData::Integer(1)
        );
        network.release(peer);
    }
}

#[test]
fn discovery_pages_fit_each_peers_byte_budget_without_shared_model_reconfiguration() {
    for authorized in [false, true] {
        let mut network = Network::new(authorized);
        let items = (b'A'..=b'E')
            .map(|first| vec![first; 100])
            .collect::<Vec<_>>();
        network.model = FixedMmsModel::new_variables(
            b"test",
            b"paged",
            b"1",
            items
                .iter()
                .map(|item| FixedVariable {
                    domain: b"LD0".to_vec(),
                    item: item.clone(),
                    encoded_value: vec![0x83, 1, 0],
                })
                .collect(),
            FixedModelLimits::default(),
        )
        .unwrap();
        let mut small = network.connect_with_limit(Some(256));
        let mut large = network.connect_with_limit(Some(1024));
        let mut marker = None;
        let mut observed = Vec::new();
        loop {
            small
                .client
                .runner_mut()
                .queue_variable_names::<TcpError>(INVOKE, 90, b"LD0", marker.as_deref())
                .unwrap();
            let bytes = network.data(&mut small);
            assert!(bytes.len() <= 256);
            let page = small
                .client
                .runner_mut()
                .accept_variable_names::<TcpError>(&bytes, 1, NameListLimits::default())
                .unwrap();
            assert_ne!(page.identifiers, [] as [std::vec::Vec<u8>; 0]);
            assert!(page.identifiers.len() <= 2);
            observed.extend(page.identifiers.iter().cloned());
            marker = page.continue_after.clone();
            // Alternating a larger peer must not change the smaller peer's budget or cursor.
            large
                .client
                .runner_mut()
                .queue_variable_names::<TcpError>(INVOKE, 90, b"LD0", None)
                .unwrap();
            let bytes = network.data(&mut large);
            let full = large
                .client
                .runner_mut()
                .accept_variable_names::<TcpError>(&bytes, 1, NameListLimits::default())
                .unwrap();
            assert_eq!(full.identifiers, items);
            assert!(full.continue_after.is_none());
            if marker.is_none() {
                break;
            }
        }
        assert_eq!(observed, items);
    }
}
