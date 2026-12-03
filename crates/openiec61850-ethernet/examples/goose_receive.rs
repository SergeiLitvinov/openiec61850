//! Explicit live interface subscription; no promiscuous mode, no implicit network selection.
#[cfg(any(target_os = "windows", target_os = "linux"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use openiec61850_ethernet::{
        MacAddress, VlanId,
        goose::GooseSubscriberConfig,
        runtime::{Admission, EthernetRuntime},
    };
    use openiec61850_platform::{
        MonotonicClock, NeverCancel, OperationContext, PcapConfig, PcapEthernetPort,
        SystemMonotonicClock,
    };
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 9 {
        return Err("usage: goose_receive device destination-mac vlan-or-untagged appid-hex control-reference dataset entries confRev duration-ms".into());
    }
    let octets = args[1]
        .split(['-', ':'])
        .map(|s| u8::from_str_radix(s, 16))
        .collect::<Result<Vec<_>, _>>()?;
    let destination = MacAddress::new(octets.try_into().map_err(|_| "MAC requires six octets")?);
    let vlan = if args[2] == "untagged" {
        None
    } else {
        Some(VlanId::new(args[2].parse()?).ok_or("invalid VLAN")?)
    };
    let duration: u64 = args[8].parse()?;
    if duration == 0 || duration > 3_600_000 {
        return Err("duration must be 1..3600000 ms".into());
    }
    let clock = SystemMonotonicClock::new();
    let port = PcapEthernetPort::open(
        &args[0],
        PcapConfig {
            promiscuous: false,
            filter: Some("ether proto 0x88b8 or (vlan and ether proto 0x88b8)"),
            ..PcapConfig::default()
        },
    )?;
    let mut runtime = EthernetRuntime::new(port, 1, 1522, 0)?;
    runtime.add_goose(
        Admission {
            interface: None,
            destination,
            source: None,
            vlan,
            app_id: u16::from_str_radix(&args[3], 16)?,
        },
        args[4].clone(),
        args[5].clone(),
        args[6].parse()?,
        GooseSubscriberConfig {
            configuration_revision: args[7].parse()?,
            maximum_time_allowed_to_live_ms: 60000,
            accept_simulation: false,
            accept_needs_commissioning: false,
        },
    )?;
    while clock.now_ms() < duration {
        runtime.poll(
            OperationContext::new(duration, &clock, &NeverCancel),
            clock.now_ms(),
            |id, event| {
                println!("subscription={id} {event:?}");
                true
            },
        )??;
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    println!("{:?}", runtime.statistics());
    Ok(())
}
#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn main() {
    eprintln!(
        "The bundled pcap backend currently supports Windows/Linux; supply EthernetPort for this platform."
    );
}
