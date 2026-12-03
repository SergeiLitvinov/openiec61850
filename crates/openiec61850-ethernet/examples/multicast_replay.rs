//! Offline classic-PCAP replay with explicit admission, bounded records and no network I/O.
use openiec61850_ethernet::{
    MacAddress, VlanId,
    goose::GooseSubscriberConfig,
    runtime::{Admission, EthernetRuntime},
    sample_layout::{SampleLayout, SampleType},
    sampled_values::SampledValuesSubscriberConfig,
};
use openiec61850_platform::{
    CapturedFrame, EthernetCapabilities, EthernetPort, MonotonicClock, NeverCancel,
    OperationContext,
};
use std::{convert::Infallible, io::Read};
struct Offline;
impl EthernetPort for Offline {
    type Error = Infallible;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }
    fn receive<'a>(&mut self, _: &'a mut [u8]) -> Result<Option<CapturedFrame<'a>>, Infallible> {
        Ok(None)
    }
    fn transmit(&mut self, _: &[u8]) -> Result<(), Infallible> {
        Ok(())
    }
}
struct Clock(u64);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "linear bounded example validates configuration before opening a resource"
)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = std::env::args().skip(1).collect::<Vec<_>>();
    if a.len() != 11 {
        return Err("usage: multicast_replay capture.pcap goose|sv destination-mac vlan|untagged appid-hex identity dataset count|type-list confRev sample-wrap tail-ms".into());
    }
    let destination = MacAddress::new(
        a[2].split(['-', ':'])
            .map(|s| u8::from_str_radix(s, 16))
            .collect::<Result<Vec<_>, _>>()?
            .try_into()
            .map_err(|_| "invalid MAC")?,
    );
    let vlan = if a[3] == "untagged" {
        None
    } else {
        Some(VlanId::new(a[3].parse()?).ok_or("invalid VLAN")?)
    };
    let admission = Admission {
        interface: None,
        destination,
        source: None,
        vlan,
        app_id: u16::from_str_radix(&a[4], 16)?,
    };
    let mut runtime = EthernetRuntime::new(Offline, 1, 1522, 0)?;
    let revision = a[8].parse()?;
    match a[1].as_str() {
        "goose" => {
            runtime.add_goose(
                admission,
                a[5].clone(),
                a[6].clone(),
                a[7].parse()?,
                GooseSubscriberConfig {
                    configuration_revision: revision,
                    maximum_time_allowed_to_live_ms: 60000,
                    accept_simulation: false,
                    accept_needs_commissioning: false,
                },
            )?;
        }
        "sv" => {
            let types = a[7]
                .split(',')
                .map(|name| match name {
                    "i8" => Ok(SampleType::I8),
                    "i16" => Ok(SampleType::I16),
                    "i32" => Ok(SampleType::I32),
                    "i64" => Ok(SampleType::I64),
                    "u8" => Ok(SampleType::U8),
                    "u16" => Ok(SampleType::U16),
                    "u32" => Ok(SampleType::U32),
                    "u64" => Ok(SampleType::U64),
                    "i24" => Ok(SampleType::I24),
                    "u24" => Ok(SampleType::U24),
                    "f32" => Ok(SampleType::F32),
                    "f64" => Ok(SampleType::F64),
                    "quality" => Ok(SampleType::Quality),
                    "utc" => Ok(SampleType::UtcTime),
                    _ => Err("unknown field type"),
                })
                .collect::<Result<Vec<_>, _>>()?;
            runtime.add_sample(
                admission,
                a[5].clone(),
                Some(a[6].clone()),
                SampleLayout::new(&types, 1400)?,
                SampledValuesSubscriberConfig {
                    configuration_revision: revision,
                    sample_count_wrap: a[9].parse()?,
                    max_sample_octets: 1400,
                    accept_unsynchronized: false,
                },
            )?;
        }
        _ => return Err("protocol must be goose or sv".into()),
    }
    let tail: u64 = a[10].parse()?;
    if tail > 60000 {
        return Err("tail exceeds 60000 ms".into());
    }
    let mut file = std::fs::File::open(&a[0])?;
    if file.metadata()?.len() > 64 * 1024 * 1024 {
        return Err("capture exceeds 64 MiB".into());
    }
    let mut header = [0u8; 24];
    file.read_exact(&mut header)?;
    let (little, nano) = match header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => return Err("requires classic PCAP; pcapng is not this format".into()),
    };
    let u32_at = |b: &[u8]| -> Result<u32, Box<dyn std::error::Error>> {
        let bytes: [u8; 4] = b.try_into()?;
        Ok(if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };
    let u16_at = |b: &[u8]| -> Result<u16, Box<dyn std::error::Error>> {
        let bytes: [u8; 2] = b.try_into()?;
        Ok(if little {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        })
    };
    if u16_at(&header[4..6])? != 2 || u16_at(&header[6..8])? != 4 || u32_at(&header[20..24])? != 1 {
        return Err("requires PCAP 2.4 Ethernet linktype without FCS flags".into());
    }
    let snap = u32_at(&header[16..20])?;
    if snap == 0 || snap > 65535 {
        return Err("invalid snap length".into());
    }
    let mut frame = [0u8; 1522];
    let mut first = None;
    let mut last = 0u64;
    let mut records = 0usize;
    let mut bytes = 24u64;
    loop {
        let mut record = [0u8; 16];
        if file.read(&mut record[..1])? == 0 {
            break;
        }
        file.read_exact(&mut record[1..])?;
        records += 1;
        if records > 1_000_000 {
            return Err("record budget exceeded".into());
        }
        let length = usize::try_from(u32_at(&record[8..12])?)?;
        if length > frame.len()
            || length < 14
            || u32::try_from(length)? > snap
            || u32_at(&record[12..16])? != u32::try_from(length)?
        {
            return Err("oversized or truncated Ethernet capture".into());
        }
        bytes = bytes
            .checked_add(16 + length as u64)
            .ok_or("byte count overflow")?;
        if bytes > 64 * 1024 * 1024 {
            return Err("capture byte budget exceeded".into());
        }
        let seconds = u64::from(u32_at(&record[..4])?);
        let fraction = u64::from(u32_at(&record[4..8])?);
        let divisor = if nano { 1_000_000_000 } else { 1_000_000 };
        if fraction >= divisor {
            return Err("invalid timestamp fraction".into());
        }
        let ticks = seconds * 1_000_000_000 + fraction * (1_000_000_000 / divisor);
        let base = *first.get_or_insert(ticks);
        if ticks < base || ticks < last {
            return Err("capture time regression".into());
        }
        last = ticks;
        let now = (ticks - base) / 1_000_000;
        file.read_exact(&mut frame[..length])?;
        let clock = Clock(now);
        runtime.poll(
            OperationContext::new(u64::MAX, &clock, &NeverCancel),
            now,
            |_, _| true,
        )??;
        runtime.replay(&frame[..length], None, now, |_, _| true)?;
    }
    let now = first.map_or(0, |base| (last - base) / 1_000_000) + tail;
    let clock = Clock(now);
    runtime.poll(
        OperationContext::new(u64::MAX, &clock, &NeverCancel),
        now,
        |_, _| true,
    )??;
    println!("records={records} {:?}", runtime.statistics());
    Ok(())
}
