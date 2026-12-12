//! Explicit SCL multicast publisher: GOOSE process values or a caller-supplied repeating SV sample.
//! Example scheduler is not a real-time guarantee. No interface opens before validation completes.
#[cfg(any(target_os = "windows", target_os = "linux"))]
#[allow(
    clippy::too_many_lines,
    reason = "linear bounded example validates configuration before opening a resource"
)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use openiec61850_ethernet::{
        MacAddress,
        goose::GoosePublisherConfig,
        sampled_values::{SampleSynchronization, SampledValuesPublisherConfig},
    };
    use openiec61850_platform::{PcapConfig, PcapEthernetPort};
    use openiec61850_scl::{
        engineering::{EngineeringDocument, EngineeringLimits},
        model::DocumentKind,
        version::{CompatibilityPolicy, SclEdition},
    };
    use openiec61850_server::{
        multicast::{SclGoosePublisher, SclSampledValuesPublisher},
        scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document},
    };
    use std::io::Read;
    fn bounded(path: &str, maximum: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take((maximum + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > maximum {
            return Err("input exceeds bound".into());
        }
        Ok(bytes)
    }
    let a = std::env::args().skip(1).collect::<Vec<_>>();
    if a.len() != 12 {
        return Err("usage: scl_multicast_publish model.cid IED AP goose|sv control-index source-mac UTC-16-hex confRev period-ns duration-ms device sample.bin|- (exact Ed2.1)".into());
    }
    let xml = bounded(&a[0], 4 * 1024 * 1024)?;
    let source = MacAddress::new(
        a[5].split(['-', ':'])
            .map(|v| u8::from_str_radix(v, 16))
            .collect::<Result<Vec<_>, _>>()?
            .try_into()
            .map_err(|_| "invalid source MAC")?,
    );
    if source.is_multicast() || source.octets() == [0; 6] {
        return Err("source must be nonzero unicast".into());
    }
    if a[6].len() != 16 || !a[6].is_ascii() {
        return Err("UTC must be 16 hex digits".into());
    }
    let mut utc = [0u8; 8];
    for (i, byte) in utc.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&a[6][2 * i..2 * i + 2], 16)?;
    }
    let duration: u64 = a[9].parse()?;
    if duration == 0 || duration > 60000 {
        return Err("duration must be 1..60000 ms".into());
    }
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_1);
    let graph = EngineeringDocument::parse(
        &xml,
        DocumentKind::Cid,
        policy,
        EngineeringLimits::default(),
    )?;
    let index: usize = a[4].parse()?;
    let selected = graph.controls.get(index).ok_or("unknown control")?;
    if selected.owner.ied != a[1] || selected.owner.access_point != a[2] {
        return Err("control belongs to another IED/AP".into());
    }
    let mut model = fixed_model_from_document(
        &xml,
        DocumentKind::Cid,
        policy,
        SclServerSelection {
            ied_name: &a[1],
            access_point_name: &a[2],
        },
        b"openiec61850",
        b"explicit multicast example",
        env!("CARGO_PKG_VERSION").as_bytes(),
        SclBuildLimits::default(),
    )?;
    model.set_utc_time(utc);
    let revision: u32 = a[7].parse()?;
    let mut goose = None;
    let mut sv = None;
    let mut sample = Vec::new();
    match a[3].as_str() {
        "goose" => {
            let publisher = SclGoosePublisher::from_scl(
                &mut model,
                &graph,
                index,
                GoosePublisherConfig {
                    configuration_revision: revision,
                    minimum_interval_ms: 4,
                    maximum_interval_ms: 1000,
                    time_allowed_to_live_multiplier: 2,
                    simulation: false,
                    needs_commissioning: false,
                },
                0,
            )?;
            publisher.set_enabled(&mut model, true)?;
            println!("{:?}", publisher.control_info());
            goose = Some(publisher);
        }
        "sv" => {
            sample = bounded(&a[11], 1400)?;
            if sample.is_empty() {
                return Err("explicit SV sample required".into());
            }
            let publisher = SclSampledValuesPublisher::from_scl(
                &mut model,
                &graph,
                index,
                SampledValuesPublisherConfig {
                    configuration_revision: revision,
                    sample_period_ns: a[8].parse()?,
                    sample_count_wrap: 65536,
                    max_sample_octets: 1400,
                    synchronization: SampleSynchronization::None,
                },
                0,
            )?;
            publisher.set_enabled(&mut model, true)?;
            println!("{:?}", publisher.control_info());
            sv = Some(publisher);
        }
        _ => return Err("protocol must be goose or sv".into()),
    }
    let mut port = PcapEthernetPort::open(
        &a[10],
        PcapConfig {
            promiscuous: false,
            ..Default::default()
        },
    )?;
    let start = std::time::Instant::now();
    let mut frames = 0u64;
    loop {
        let elapsed = start.elapsed();
        let ms = u64::try_from(elapsed.as_millis())?;
        if ms >= duration {
            break;
        }
        if let Some(publisher) = &mut goose
            && publisher.publish_to(&model, source, ms, &mut port)?
        {
            frames += 1;
        }
        if let Some(publisher) = &mut sv
            && publisher.publish_to(
                &model,
                source,
                u64::try_from(elapsed.as_nanos())?,
                &mut port,
                |_, _, _, out| {
                    if sample.len() > out.len() {
                        return Err("sample exceeds output");
                    }
                    out[..sample.len()].copy_from_slice(&sample);
                    Ok::<usize, &str>(sample.len())
                },
            )?
        {
            frames += 1;
        }
        std::thread::sleep(std::time::Duration::from_micros(50));
    }
    println!("transmitted_frames={frames}; timing/allocation guarantees not measured");
    Ok(())
}
#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn main() {
    eprintln!("Bundled pcap publisher supports Windows/Linux; use EthernetPort on other targets.");
}
