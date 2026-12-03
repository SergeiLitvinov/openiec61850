//! Two original TCP associations observing the same public LCB without reengineering it.
use super::*;

struct SecondGuard;
const SECOND: CallerSettingEngineeringEvidence = CallerSettingEngineeringEvidence {
    association_epoch: 10,
    model_version: 3,
};
impl CallerSettingEngineeringGuard for SecondGuard {
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence> {
        Some(SECOND)
    }
}
fn attach<'a>(
    client: IedClient<ObservedTcp>,
    guard: &'a dyn CallerSettingEngineeringGuard,
    evidence: CallerSettingEngineeringEvidence,
    profile: CallerLcbProfile,
    context: OperationContext<'_>,
) -> LcbSession<'a, ObservedTcp> {
    let reference = LcbReference::new("PeerLD0", "LLN0", "first").unwrap();
    let config = LcbConfiguration::new(
        "PeerLD0/LLN0$alternate",
        "PeerLD0/LLN0$secondlog",
        TriggerOptions::from_wire(0x40).unwrap(),
        250,
    )
    .unwrap();
    match client.into_lcb(
        reference,
        config,
        profile,
        CallerSettingEngineeringBinding::new(guard, evidence),
        context.deadline_ms(),
    ) {
        Ok(session) => session,
        Err(error) => panic!("{:?}", error.reason),
    }
}
fn finish(
    mut session: LcbSession<'_, ObservedTcp>,
    context: OperationContext<'_>,
) -> IedClient<ObservedTcp> {
    session
        .command(CallerLcbCommand::Finish, context.now_ms())
        .unwrap();
    let (client, progress) = session.into_recovery();
    assert_eq!(progress.phase, CallerLcbPhase::Complete);
    assert_eq!(client.state(), MmsClientState::Ready);
    client
}
fn enable(
    mut first: LcbSession<'_, ObservedTcp>,
    binding: &str,
    context: OperationContext<'_>,
) -> IedClient<ObservedTcp> {
    first
        .command(CallerLcbCommand::Configure, context.now_ms())
        .unwrap();
    step(&mut first, context, binding);
    assert!(
        step(&mut first, context, binding)
            .progress
            .configuration_verified
    );
    first
        .command(CallerLcbCommand::Enable, context.now_ms())
        .unwrap();
    step(&mut first, context, binding);
    assert_eq!(
        step(&mut first, context, binding).progress.enabled,
        Some(true)
    );
    finish(first, context)
}
fn connect(address: std::net::SocketAddr, context: OperationContext<'_>) -> IedClient<ObservedTcp> {
    let second_driver = ObservedTcp {
        tcp: StdTcpStream::connect(address, context).unwrap(),
        current: Rc::new(Cell::new(true)),
        invalidate: Rc::new(Cell::new(false)),
    };
    let mut second =
        IedClient::from_stream(second_driver, IedClientConfig::default(), context).unwrap();
    second.blocking().associate(context).unwrap();
    second
}
pub(super) fn run(
    first: LcbSession<'_, ObservedTcp>,
    guard: &Guard,
    address: std::net::SocketAddr,
    profile: CallerLcbProfile,
    binding: &str,
    context: OperationContext<'_>,
) {
    let first = enable(first, binding, context);
    let second = connect(address, context);
    let second_guard = SecondGuard;
    let mut second = attach(second, &second_guard, SECOND, profile, context);
    let observed = step(&mut second, context, binding);
    assert_eq!(observed.progress.enabled, Some(true));
    assert_eq!(
        second.command(CallerLcbCommand::Configure, context.now_ms()),
        Err(CallerLcbError::Enabled)
    );
    // No reservation is inferred for this public LCB: another association may disable it.
    second
        .command(CallerLcbCommand::Disable, context.now_ms())
        .unwrap();
    step(&mut second, context, binding);
    assert_eq!(
        step(&mut second, context, binding).progress.enabled,
        Some(false)
    );
    let mut second = finish(second, context);

    // Explicit fresh inspection on the original first connection; no hidden reconnect/replay.
    let mut first = attach(first, guard, EVIDENCE, profile, context);
    assert_eq!(
        step(&mut first, context, binding).progress.enabled,
        Some(false)
    );
    let mut first = finish(first, context);
    first.blocking().identify(context).unwrap();
    second.blocking().identify(context).unwrap();
    first.blocking().close(context).unwrap();
    second.blocking().close(context).unwrap();
    println!("MULTI LCB PASS binding={binding} clients=2 shared_enable=1 engineering_unchanged=1");
}

pub(super) fn race(
    first: LcbSession<'_, ObservedTcp>,
    guard: &Guard,
    address: std::net::SocketAddr,
    profile: CallerLcbProfile,
    binding: &str,
    context: OperationContext<'_>,
) {
    let second = connect(address, context);
    let second_guard = SecondGuard;
    let mut second = attach(second, &second_guard, SECOND, profile, context);
    assert_eq!(
        step(&mut second, context, binding).progress.enabled,
        Some(false)
    );
    // Deliberately stale enable observation; the engineering identities stay unchanged.
    let first = enable(first, binding, context);
    second
        .command(CallerLcbCommand::Configure, context.now_ms())
        .unwrap();
    let refused = step(&mut second, context, binding);
    // Enabled-state refusal is temporarily-unavailable (2), not the access
    // policy handler's object-access-denied (3) used by the permission fixture.
    assert_eq!(refused.writes, Some(vec![WriteResult::Failure(2); 4]));
    assert_eq!(
        refused.progress.failure,
        Some(CallerLcbError::Access {
            attribute: CallerLcbAttribute::DataSet,
            code: 2,
        })
    );
    assert_eq!(
        (
            refused.progress.admitted,
            refused.progress.acknowledged,
            refused.progress.succeeded,
            refused.progress.uncertain
        ),
        (15, 15, 0, 0)
    );
    let (second, progress) = second.into_recovery();
    assert_eq!(progress.phase, CallerLcbPhase::Failed);
    assert_ne!(second.state(), MmsClientState::Ready);

    let mut first = attach(first, guard, EVIDENCE, profile, context);
    assert_eq!(
        step(&mut first, context, binding).progress.enabled,
        Some(true)
    );
    first
        .command(CallerLcbCommand::Disable, context.now_ms())
        .unwrap();
    step(&mut first, context, binding);
    let restored = step(&mut first, context, binding);
    assert_eq!(restored.progress.enabled, Some(false));
    assert!(restored.progress.configuration_verified);
    let mut first = finish(first, context);
    first.blocking().identify(context).unwrap();
    first.blocking().close(context).unwrap();
    println!("RACE LCB PASS binding={binding} clients=2 rejected=4 replay=0");
}
