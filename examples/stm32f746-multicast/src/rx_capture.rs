//! Binary RTT capture at the DMA dequeue boundary.
use core::cell::RefCell;
use cortex_m::interrupt::{self, Mutex};
#[cfg(not(feature = "goose-rx-hardware"))]
use openiec61850_platform::CaptureTimestamp;
use openiec61850_platform::CapturedFrame;
use rtt_target::{ChannelMode::NoBlockSkip, UpChannel};

const CLOCK_HZ: u64 =
    if cfg!(feature = "ied-flash") || crate::sampling::SAMPLE_HZ > crate::protocol::RATE {
        216_000_000
    } else {
        96_000_000
    };
static STATE: Mutex<RefCell<Option<Capture>>> = Mutex::new(RefCell::new(None));

struct Capture {
    channel: UpChannel,
    #[cfg(not(feature = "goose-rx-hardware"))]
    last_ticks: u64,
    #[cfg(not(feature = "goose-rx-hardware"))]
    last_cycles: u32,
    #[cfg(not(feature = "goose-rx-hardware"))]
    cycles: u64,
    discontinuity: bool,
    rx: u32,
    errors: u32,
    selected: u32,
    dropped: u32,
    #[cfg(feature = "goose-rx-hardware")]
    missing_timestamps: u32,
    dma_missed: u32,
    dma_fifo_or_runt: u32,
    dma_counter_overflow: u32,
    next_dma_sample: u64,
    next_status: u64,
}

pub fn initialize() {
    #[cfg(feature = "sv-rx-hardware")]
    let channels = rtt_target::rtt_init! {
        up: {
            0: { size: 1024, mode: NoBlockSkip, name: "Terminal" }
            1: { size: 65536, mode: NoBlockSkip, name: "SV-RX" }
        }
    };
    #[cfg(not(feature = "sv-rx-hardware"))]
    let channels = rtt_target::rtt_init! {
        up: {
            0: { size: 1024, mode: NoBlockSkip, name: "Terminal" }
            1: { size: 8192, mode: NoBlockSkip, name: "GOOSE-RX" }
        }
    };
    rtt_target::set_print_channel(channels.up.0);
    interrupt::free(|cs| {
        *STATE.borrow(cs).borrow_mut() = Some(Capture {
            channel: channels.up.1,
            #[cfg(not(feature = "goose-rx-hardware"))]
            last_ticks: 0,
            #[cfg(not(feature = "goose-rx-hardware"))]
            last_cycles: 0,
            #[cfg(not(feature = "goose-rx-hardware"))]
            cycles: 0,
            discontinuity: false,
            rx: 0,
            errors: 0,
            selected: 0,
            dropped: 0,
            #[cfg(feature = "goose-rx-hardware")]
            missing_timestamps: 0,
            dma_missed: 0,
            dma_fifo_or_runt: 0,
            dma_counter_overflow: 0,
            next_dma_sample: 0,
            next_status: 1000,
        });
    });
}

#[cfg(not(feature = "goose-rx-hardware"))]
pub fn timestamp(ticks: u64) -> Option<CaptureTimestamp> {
    let cycles = crate::metrics::now();
    interrupt::free(|cs| {
        let mut state = STATE.borrow(cs).borrow_mut();
        let capture = state.as_mut().unwrap();
        if ticks < capture.last_ticks
            || ticks - capture.last_ticks >= (1u64 << 32) * 1000 / CLOCK_HZ
        {
            capture.discontinuity = true;
        }
        capture.last_ticks = ticks;
        capture.cycles += u64::from(cycles.wrapping_sub(capture.last_cycles));
        capture.last_cycles = cycles;
        if capture.discontinuity {
            return None;
        }
        CaptureTimestamp::new(
            capture.cycles / CLOCK_HZ,
            ((capture.cycles % CLOCK_HZ) * 1_000_000_000 / CLOCK_HZ) as u32,
        )
    })
}

#[path = "rx_filter.rs"]
mod filter;
const SV: bool = cfg!(feature = "sv-rx-hardware");

pub fn observe(
    result: &Result<Option<CapturedFrame<'_>>, crate::port::Error>,
    ticks: u64,
    #[cfg(feature = "goose-rx-hardware")] dequeue_delay_ns: Option<u32>,
) {
    // Sample on idle turns as well, to extend the 32-bit DWT across quiet periods.
    #[cfg(not(feature = "goose-rx-hardware"))]
    let _ = timestamp(ticks);
    interrupt::free(|cs| {
        let mut state = STATE.borrow(cs).borrow_mut();
        let capture = state.as_mut().unwrap();
        if ticks >= capture.next_dma_sample {
            // RM0385 ETH_DMAMFBOCR is clear-on-read. This is the only reader.
            let dma = unsafe { &*stm32_eth::stm32::ETHERNET_DMA::ptr() };
            let sample = dma.dmamfbocr.read();
            capture.dma_missed = capture
                .dma_missed
                .saturating_add(u32::from(sample.mfc().bits()));
            capture.dma_fifo_or_runt = capture
                .dma_fifo_or_runt
                .saturating_add(u32::from(sample.mfa().bits()));
            capture.dma_counter_overflow |=
                u32::from(sample.omfc().bit()) | (u32::from(sample.ofoc().bit()) << 1);
            capture.next_dma_sample = ticks + 10;
        }
        match result {
            Ok(Some(frame)) => {
                capture.rx = capture.rx.saturating_add(1);
                if filter::selected(frame.bytes, SV) {
                    capture.selected = capture.selected.saturating_add(1);
                    #[cfg(feature = "goose-rx-hardware")]
                    if frame.timestamp.is_none() {
                        capture.missing_timestamps = capture.missing_timestamps.saturating_add(1);
                    }
                    let header = if cfg!(feature = "goose-rx-hardware") {
                        24
                    } else {
                        20
                    };
                    let mut record = [0; 24 + 1522];
                    if let Some(time) = frame.timestamp.filter(|_| frame.bytes.len() <= 1522) {
                        record[..4].copy_from_slice(b"GRX2");
                        #[cfg(feature = "goose-rx-hardware")]
                        {
                            record[..4].copy_from_slice(if SV { b"SVX3" } else { b"GRX3" });
                            record[20..24].copy_from_slice(
                                &dequeue_delay_ns.unwrap_or(u32::MAX).to_le_bytes(),
                            );
                        }
                        record[4..8].copy_from_slice(&(frame.bytes.len() as u32).to_le_bytes());
                        let ns = time.seconds() * 1_000_000_000 + u64::from(time.nanoseconds());
                        record[8..16].copy_from_slice(&ns.to_le_bytes());
                        record[16..20].copy_from_slice(&capture.selected.to_le_bytes());
                        let end = header + frame.bytes.len();
                        record[header..end].copy_from_slice(frame.bytes);
                        if capture.channel.write(&record[..end]) != end {
                            capture.dropped = capture.dropped.saturating_add(1);
                        }
                    } else {
                        capture.dropped = capture.dropped.saturating_add(1);
                    }
                }
            }
            Ok(None) => {}
            Err(_) => capture.errors = capture.errors.saturating_add(1),
        }
        if ticks >= capture.next_status {
            let mut record = [0; if cfg!(feature = "goose-rx-hardware") {
                56
            } else {
                48
            }];
            #[cfg(not(feature = "goose-rx-hardware"))]
            record[..4].copy_from_slice(b"GRS3");
            #[cfg(feature = "goose-rx-hardware")]
            {
                record[..4].copy_from_slice(if SV { b"SVS4" } else { b"GRS4" });
                record[48..52].copy_from_slice(&capture.missing_timestamps.to_le_bytes());
                let ptp = unsafe { &*stm32_eth::stm32::ETHERNET_PTP::ptr() };
                record[52..56]
                    .copy_from_slice(&u32::from(ptp.ptpssir.read().stssi().bits()).to_le_bytes());
            }
            let values = [
                CLOCK_HZ as u32,
                capture.rx,
                capture.errors,
                capture.selected,
                capture.dropped,
                u32::from(capture.discontinuity),
                capture.dma_missed,
                capture.dma_fifo_or_runt,
                capture.dma_counter_overflow,
            ];
            for (slot, value) in record[4..40].chunks_exact_mut(4).zip(values) {
                slot.copy_from_slice(&value.to_le_bytes());
            }
            record[40..48].copy_from_slice(&ticks.to_le_bytes());
            if capture.channel.write(&record) == record.len() {
                capture.next_status = ticks + 1000;
            }
        }
    });
}
