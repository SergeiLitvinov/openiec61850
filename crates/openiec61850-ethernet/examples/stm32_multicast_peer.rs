//! Finite, explicitly selected lab link test for the STM32F746 example profiles.
#[cfg(any(target_os = "windows", target_os = "linux"))]
#[path = "support/stm32_profile.rs"]
mod protocol;

#[cfg(any(target_os = "windows", target_os = "linux"))]
use openiec61850_ethernet::goose::GooseTransmission;
#[cfg(any(target_os = "windows", target_os = "linux"))]
use openiec61850_platform::{EthernetPort, PcapConfig, PcapEthernetPort};
#[cfg(any(target_os = "windows", target_os = "linux"))]
use std::time::{Duration, Instant};

#[allow(
    clippy::too_many_lines,
    reason = "Keep setup, capture and pass criteria for the lab run together"
)]
#[cfg(any(target_os = "windows", target_os = "linux"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let options = args.get(2..).unwrap_or_default();
    let device_timing = options.iter().any(|arg| arg == "--device-timing");
    let receive_only = options.iter().any(|arg| arg == "--receive-only");
    let multi_asdu = options.iter().any(|arg| arg == "--multi-asdu");
    let configured_count = options.iter().find_map(|arg| arg.strip_prefix("--asdus="));
    let configured_rate = options.iter().find_map(|arg| arg.strip_prefix("--rate="));
    let rate = configured_rate
        .map(str::parse::<u16>)
        .transpose()?
        .unwrap_or(protocol::RATE);
    let asdus = configured_count
        .map(str::parse::<usize>)
        .transpose()?
        .unwrap_or(if multi_asdu { 2 } else { 1 });
    let print_sample = options.iter().any(|arg| arg == "--print-sv-sample");
    let print_goose_state = options.iter().any(|arg| arg == "--print-goose-state");
    if args.len() < 2
        || usize::from(rate) < asdus
        || !(1..=protocol::MAX_SV_ASDUS).contains(&asdus)
        || (multi_asdu && configured_count.is_some())
        || options.len()
            != usize::from(device_timing)
                + usize::from(receive_only)
                + usize::from(multi_asdu)
                + usize::from(print_sample)
                + usize::from(print_goose_state)
                + usize::from(configured_count.is_some())
                + usize::from(configured_rate.is_some())
    {
        return Err(
            "usage: stm32_multicast_peer explicit-pcap-device duration-seconds(1..1800) [--device-timing] [--receive-only] [--asdus=1..8 | --multi-asdu] [--rate=sample-hz] [--print-sv-sample] [--print-goose-state]".into(),
        );
    }
    let seconds: u64 = args[1].parse()?;
    if !(1..=1800).contains(&seconds) {
        return Err("duration must be 1..1800 seconds".into());
    }
    let mut port = PcapEthernetPort::open(
        &args[0],
        PcapConfig {
            promiscuous: true,
            filter: Some("ether proto 0x88b8 or ether proto 0x88ba"),
            ..PcapConfig::default()
        },
    )?;
    let start = Instant::now();
    let (mut input, mut output) = ([0; 1522], [0; 256]);
    let (mut goose, mut sv, mut invalid, mut gaps) = (0u64, 0u64, 0u64, 0u64);
    let (mut previous, mut last_goose) = (None, None);
    let mut sample_times = Vec::new();
    let (mut sends, mut next_tx) = (0u32, Duration::ZERO);
    let mut next_status = Duration::ZERO;
    let mut sample_printed = false;
    while start.elapsed() < Duration::from_secs(seconds) {
        for _ in 0..256 {
            let Some(frame) = port.receive(&mut input)? else {
                break;
            };
            let message = if rate == protocol::RATE {
                protocol::receive(frame.bytes, protocol::BOARD)
            } else {
                protocol::receive_at_rate(frame.bytes, protocol::BOARD, rate)
            };
            match message {
                Ok(Some(protocol::Message::Goose {
                    state,
                    number,
                    sequence,
                })) => {
                    if last_goose.is_some_and(|(old_number, old_sequence)| {
                        number == old_number && sequence <= old_sequence
                    }) {
                        invalid += 1;
                    }
                    last_goose = Some((number, sequence));
                    goose += 1;
                    if print_goose_state {
                        println!("GOOSE stNum={number} sqNum={sequence} button={state}");
                    }
                }
                Ok(Some(message)) => {
                    let (count, last) = match message {
                        protocol::Message::Sv { count } if asdus == 1 => (count, count),
                        protocol::Message::SvBatch { first, last, count } if count == asdus => {
                            (first, last)
                        }
                        _ => {
                            invalid += 1;
                            continue;
                        }
                    };
                    record_sample(&mut sample_times, frame.timestamp, !device_timing).map_err(|error| {
                        format!("{error}; sample={} previous_count={previous:?} count={count} host_elapsed_ns={}", sv + 1, start.elapsed().as_nanos())
                    })?;
                    if count >= rate
                        || previous.is_some_and(|last| count != protocol::next_count(last, 1, rate))
                    {
                        gaps += 1;
                    }
                    previous = Some(last);
                    sv += 1;
                    if print_sample && !sample_printed && (count == 0 || last < count) {
                        print_sv_sample(frame.bytes)?;
                        sample_printed = true;
                    }
                }
                Err(()) => invalid += 1,
                Ok(None) => (),
            }
        }
        let elapsed = start.elapsed();
        // Do not inject until the exact board lab stream has actually been observed.
        if !receive_only && goose > 0 && sv > 0 && elapsed >= next_tx {
            let metadata = GooseTransmission {
                state_number: 1 + sends / 10,
                sequence_number: sends % 10,
                configuration_revision: 1,
                time_allowed_to_live_ms: 500,
                simulation: false,
                needs_commissioning: false,
            };
            let n = protocol::goose(protocol::HOST, metadata, (sends / 10) % 2 != 0, &mut output);
            port.transmit(&output[..n])?;
            let n = protocol::sv(
                protocol::HOST,
                u16::try_from(sends % u32::from(protocol::RATE))?,
                &mut output,
            );
            port.transmit(&output[..n])?;
            sends += 1;
            next_tx = elapsed + Duration::from_millis(100);
        }
        if elapsed >= next_status {
            println!(
                "rx_goose={goose} rx_sv={sv} invalid={invalid} sv_gaps={gaps} tx_pairs={sends}"
            );
            next_status = elapsed + Duration::from_secs(1);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    if goose == 0
        || sv < 2
        || (!receive_only && sends == 0)
        || invalid != 0
        || gaps != 0
        || (print_sample && !sample_printed)
    {
        return Err(format!(
            "lab exchange incomplete: goose={goose} sv={sv} tx_pairs={sends} invalid={invalid} sv_gaps={gaps}"
        )
        .into());
    }
    print_sample_timing(&sample_times)?;
    if configured_rate.is_some() {
        let span = sample_times[sample_times.len() - 1]
            .checked_sub(sample_times[0])
            .filter(|span| !span.is_zero())
            .ok_or("No SV timing span")?;
        let intervals = f64::from(u32::try_from(sample_times.len() - 1)?);
        let observed = intervals * f64::from(u32::try_from(asdus)?) / span.as_secs_f64();
        if (observed - f64::from(rate)).abs() > f64::from(rate) * 0.01 {
            return Err(format!("SV sample rate {observed:.3} Hz outside 1% of {rate} Hz").into());
        }
    }
    if asdus > 1 {
        println!("SV multi-ASDU: frames={sv} asdus={}", asdus as u64 * sv);
    }
    println!(
        "PASS host decoded board GOOSE/SV: goose={goose} sv={sv} gaps={gaps}; tx_pairs={sends}"
    );
    Ok(())
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn print_sv_sample(bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    use openiec61850_ethernet::{
        EthernetLimits,
        apdu::{ApduLimits, SvNumericEncoding, decode_sampled_values_apdu_with_encoding},
        decode_application_pdu, decode_ethernet_frame,
    };
    let ethernet = decode_ethernet_frame(bytes, EthernetLimits::default())
        .map_err(|_| "could not reopen validated SV Ethernet frame")?;
    let application = decode_application_pdu(ethernet.payload, protocol::SV_APDU_CAPACITY)
        .map_err(|_| "could not reopen validated SV application frame")?;
    let sv = decode_sampled_values_apdu_with_encoding(
        application.apdu,
        ApduLimits::default(),
        SvNumericEncoding::FixedWidth,
    )
    .map_err(|_| "could not reopen validated SV APDU")?;
    let sample = sv
        .asdus()
        .filter_map(Result::ok)
        .find(|asdu| asdu.sample_count == 0)
        .ok_or("missing smpCnt=0 SV ASDU")?
        .sample;
    print!("SV-SAMPLE smpCnt=0 hex=");
    for byte in sample {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
#[cfg(any(target_os = "windows", target_os = "linux"))]
fn record_sample(
    times: &mut Vec<Duration>,
    stamp: Option<openiec61850_platform::CaptureTimestamp>,
    require_increasing: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let stamp = stamp.ok_or("SV timing requires backend capture timestamps")?;
    let time = Duration::new(stamp.seconds(), stamp.nanoseconds());
    if let Some(last) = times
        .last()
        .filter(|last| require_increasing && time <= **last)
    {
        return Err(format!(
            "SV capture timestamps did not increase: previous_ns={} current_ns={} regression_ns={}",
            last.as_nanos(),
            time.as_nanos(),
            last.as_nanos() - time.as_nanos()
        )
        .into());
    }
    if times.len() >= 200_000 {
        return Err("SV timestamp budget exceeded".into());
    }
    times.push(time);
    Ok(())
}
#[cfg(any(target_os = "windows", target_os = "linux"))]
fn print_sample_timing(sample_times: &[Duration]) -> Result<(), Box<dyn std::error::Error>> {
    let duration = sample_times
        .last()
        .ok_or("No SV samples")?
        .checked_sub(sample_times[0])
        .filter(|n| !n.is_zero())
        .ok_or("No SV timing span")?
        .as_nanos();
    let mut intervals: Vec<_> = sample_times
        .windows(2)
        .map(|w| {
            i128::try_from(w[1].as_nanos()).unwrap() - i128::try_from(w[0].as_nanos()).unwrap()
        })
        .collect();
    let equal = intervals.iter().filter(|&&v| v == 0).count();
    let regressed = intervals.iter().filter(|&&v| v < 0).count();
    for (index, pair) in sample_times
        .windows(2)
        .enumerate()
        .filter(|(_, p)| p[1] <= p[0])
        .take(8)
    {
        println!(
            "SV-CLOCK-PAIR sample={} previous_ns={} current_ns={}",
            index + 2,
            pair[0].as_nanos(),
            pair[1].as_nanos()
        );
    }
    println!(
        "SV-CLOCK valid={} equal={} regressions={}",
        equal == 0 && regressed == 0,
        equal,
        regressed
    );
    intervals.sort_unstable();
    let n = intervals.len();
    let rate = u128::try_from(sample_times.len() - 1)? * 1_000_000_000_000 / duration;
    println!(
        "SV-TIMING samples={} span_ns={} rate_hz={}.{:03} interval_ns_min={} p50={} p95={} max={}",
        sample_times.len(),
        duration,
        rate / 1000,
        rate % 1000,
        intervals[0],
        intervals[(n - 1) / 2],
        intervals[(n - 1) * 95 / 100],
        intervals[n - 1]
    );
    Ok(())
}

#[cfg(all(test, any(target_os = "windows", target_os = "linux")))]
mod tests {
    use super::*;
    #[test]
    fn device_timing_retains_equal_and_regressing_host_stamps_exactly() {
        use openiec61850_platform::CaptureTimestamp;
        let mut times = Vec::new();
        for nanos in [20, 20, 19, 30] {
            record_sample(&mut times, CaptureTimestamp::new(1, nanos), false).unwrap();
        }
        assert_eq!(
            times.iter().map(Duration::subsec_nanos).collect::<Vec<_>>(),
            [20, 20, 19, 30]
        );
        print_sample_timing(&times).unwrap();
        assert!(record_sample(&mut times, None, false).is_err());
    }
    #[test]
    fn timestamp_refusal_preserves_evidence_and_reports_the_exact_regression() {
        use openiec61850_platform::CaptureTimestamp;
        let mut times = Vec::new();
        let stamp = |nanos| CaptureTimestamp::new(17, nanos);
        record_sample(&mut times, stamp(20_000_000), true).unwrap();
        record_sample(&mut times, stamp(30_000_000), true).unwrap();
        let retained = times.clone();
        for (next, regression) in [(30_000_000, 0), (29_999_000, 1_000)] {
            let message = record_sample(&mut times, stamp(next), true)
                .unwrap_err()
                .to_string();
            assert!(message.contains(&format!("regression_ns={regression}")));
            assert!(message.contains("previous_ns=17030000000"));
            assert_eq!(times, retained);
        }
        assert!(record_sample(&mut times, None, true).is_err());
        assert_eq!(times, retained);
        record_sample(&mut times, stamp(40_000_000), true).unwrap();
        assert_eq!(times.len(), 3);
    }
    #[test]
    fn every_truncated_frame_is_refused_and_wrong_source_is_not_admitted() {
        let mut bytes = [0; 256];
        for count in [0, 1, 99, 32768, u16::MAX] {
            let n = protocol::sv(protocol::BOARD, count, &mut bytes);
            assert_eq!(
                protocol::receive(&bytes[..n], protocol::BOARD),
                Ok(Some(protocol::Message::Sv { count }))
            );
            for length in 0..n {
                assert!(!matches!(
                    protocol::receive(&bytes[..length], protocol::BOARD),
                    Ok(Some(_))
                ));
            }
            assert_eq!(protocol::receive(&bytes[..n], protocol::HOST), Ok(None));
            bytes[n..n + 8].fill(0);
            assert_eq!(
                protocol::receive(&bytes[..n + 8], protocol::BOARD),
                Ok(Some(protocol::Message::Sv { count }))
            );
        }
    }
    #[test]
    fn sv_rejects_corruption_in_every_value_and_quality_octet() {
        let mut bytes = [0; 256];
        let n = protocol::sv(protocol::BOARD, 0, &mut bytes);
        let first_channel = [0xff, 0xff, 0xff, 0xce, 0, 0, 8, 0];
        let start = bytes[..n]
            .windows(8)
            .position(|bytes| bytes == first_channel)
            .unwrap();
        for offset in start..start + 32 {
            bytes[offset] ^= 1;
            assert!(
                protocol::receive(&bytes[..n], protocol::BOARD).is_err(),
                "octet {offset}"
            );
            bytes[offset] ^= 1;
        }
        assert_eq!(
            protocol::receive(&bytes[..n], protocol::BOARD),
            Ok(Some(protocol::Message::Sv { count: 0 }))
        );
    }
    #[test]
    fn sv_pair_checks_both_asdus_and_accepts_counter_wrap() {
        let mut bytes = [0; 256];
        let n = protocol::sv_batch::<2>(protocol::BOARD, 99, &mut bytes);
        assert_eq!(
            protocol::receive(&bytes[..n], protocol::BOARD),
            Ok(Some(protocol::Message::SvBatch {
                first: 99,
                last: 0,
                count: 2
            }))
        );
        let second_sample = [0xff, 0xff, 0xff, 0xce, 0, 0, 8, 0];
        let start = bytes[..n]
            .windows(8)
            .position(|bytes| bytes == second_sample)
            .unwrap();
        bytes[start + 7] ^= 1;
        assert!(protocol::receive(&bytes[..n], protocol::BOARD).is_err());
    }
    #[test]
    fn sv_larger_batches_validate_across_wrap() {
        fn check<const N: usize>() {
            let mut bytes = [0; protocol::SV_FRAME_CAPACITY];
            let n = protocol::sv_batch::<N>(protocol::BOARD, 98, &mut bytes);
            assert_eq!(
                protocol::receive(&bytes[..n], protocol::BOARD),
                Ok(Some(protocol::Message::SvBatch {
                    first: 98,
                    last: u16::try_from(N - 3).unwrap(),
                    count: N,
                }))
            );
        }
        check::<3>();
        check::<6>();
        check::<8>();
    }
    #[test]
    fn goose_retains_state_sequence_and_nonzero_boolean() {
        let mut bytes = [0; 256];
        for state in [false, true] {
            let meta = GooseTransmission {
                state_number: 19,
                sequence_number: 257,
                configuration_revision: 1,
                time_allowed_to_live_ms: 500,
                simulation: false,
                needs_commissioning: false,
            };
            let n = protocol::goose(protocol::BOARD, meta, state, &mut bytes);
            assert_eq!(
                protocol::receive(&bytes[..n], protocol::BOARD),
                Ok(Some(protocol::Message::Goose {
                    state,
                    number: 19,
                    sequence: 257
                }))
            );
            bytes[20] ^= 1; // Reserved application-header octet, not payload.
            assert!(protocol::receive(&bytes[..n], protocol::BOARD).is_err());
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn main() -> Result<(), &'static str> {
    Err("The capture backend requires Windows or Linux")
}
