//! Query numeric SNTP peers without changing the system clock.
use openiec61850_platform::{NeverCancel, OperationContext, StdUdpPort, SystemMonotonicClock};
use openiec61850_sntp::{
    Client, ClientLimits, NtpTimestamp, NtpVersion, PollEvent, PoolEvent, SelectionPolicy,
    SourcePool, TimestampClock,
};
use std::{
    collections::HashSet,
    error::Error,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
struct WallClock;
impl TimestampClock for WallClock {
    fn timestamp(&self) -> NtpTimestamp {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|time| NtpTimestamp::from_unix(time.as_secs(), time.subsec_nanos()).ok())
            .unwrap_or_default()
    }
}
const USAGE: &str = "usage: query <numeric-ip:port> [3|4] or query pool <quorum> [--peer-timeout-ms <1..30000>] <3|4>@<numeric-ip:port> ...";

fn parse_version(value: &str) -> Result<NtpVersion, Box<dyn Error>> {
    match value {
        "4" => Ok(NtpVersion::V4),
        "3" => Ok(NtpVersion::V3),
        _ => Err(USAGE.into()),
    }
}

fn client(peer: SocketAddr, version: NtpVersion) -> Result<Client<StdUdpPort>, Box<dyn Error>> {
    let local = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()?;
    Ok(Client::new_with_version(
        StdUdpPort::bind(local, peer)?,
        ClientLimits::default(),
        version,
    )?)
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let first = args.next().ok_or(USAGE)?;
    if first == "pool" {
        let quorum = args.next().ok_or(USAGE)?.parse()?;
        let mut args = args.peekable();
        let timeout_ms = if args.peek().is_some_and(|arg| arg == "--peer-timeout-ms") {
            args.next();
            let timeout = args.next().ok_or(USAGE)?.parse()?;
            if !(1..=30_000).contains(&timeout) {
                return Err(USAGE.into());
            }
            timeout
        } else {
            2_000
        };
        return query_pool(quorum, timeout_ms, args);
    }
    let peer = first.parse()?;
    let version = parse_version(args.next().as_deref().unwrap_or("4"))?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let mut client = client(peer, version)?;
    let monotonic = SystemMonotonicClock::new();
    let context = OperationContext::new(5000, &monotonic, &NeverCancel);
    client.begin(context)?;
    loop {
        match client.poll(&WallClock, context)? {
            PollEvent::Sample(sample) => {
                println!("Unauthenticated sample: {sample:?}");
                break;
            }
            PollEvent::Kiss(code) => {
                println!("Server control: {code:?}");
                break;
            }
            PollEvent::Discarded(error) => eprintln!("Discarded: {error}"),
            PollEvent::IgnoredKiss(code) => eprintln!("Ignored server control: {code:?}"),
            PollEvent::Pending | PollEvent::Sent => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    Ok(())
}

fn query_pool(
    quorum: usize,
    timeout_ms: u64,
    args: impl Iterator<Item = String>,
) -> Result<(), Box<dyn Error>> {
    let mut endpoints = HashSet::new();
    let peers = args
        .map(|arg| {
            let (version, address) = arg.split_once('@').ok_or(USAGE)?;
            let address = address.parse()?;
            if !endpoints.insert(address) {
                return Err("duplicate SNTP endpoint".into());
            }
            Ok((address, parse_version(version)?))
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let policy = SelectionPolicy {
        min_agree: quorum,
        max_age_ms: 30_000,
        max_distance_q32: 1 << 32,
        oscillator_ppm: 15,
    };
    if !policy.is_valid(peers.len()) {
        return Err("invalid SNTP quorum or empty peer list".into());
    }
    let clients = peers
        .iter()
        .map(|&(address, version)| client(address, version))
        .collect::<Result<Vec<_>, _>>()?;
    let mut pool = SourcePool::with_storage(clients, vec![None; peers.len()], policy, timeout_ms)?;
    let monotonic = SystemMonotonicClock::new();
    let context = OperationContext::new(30_000, &monotonic, &NeverCancel);
    pool.start(context)?;
    loop {
        match pool.poll(&WallClock, context)? {
            PoolEvent::Complete(result) => {
                let selected = result?;
                println!(
                    "Unauthenticated selection from {}: {selected:?}",
                    peers[selected.source].0
                );
                return Ok(());
            }
            PoolEvent::PeerFailed { source, error } => eprintln!("{}: {error}", peers[source].0),
            PoolEvent::Query {
                event: PollEvent::Pending,
                ..
            } => {
                std::thread::sleep(Duration::from_millis(10));
            }
            PoolEvent::Query { source, event } => eprintln!("{}: {event:?}", peers[source].0),
            PoolEvent::Started { .. } => {}
        }
    }
}
