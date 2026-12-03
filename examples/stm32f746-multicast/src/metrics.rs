//! On-target DWT cycle samples and conservative painted-stack high-water observation.
use core::{
    fmt::{self, Write},
    sync::atomic::{AtomicU32, Ordering},
};

/// Format outside RTT's interrupt-masked writer; only the short byte copy is serialized.
pub fn log(args: fmt::Arguments<'_>) {
    struct Line {
        bytes: [u8; 256],
        used: usize,
    }
    impl Write for Line {
        fn write_str(&mut self, value: &str) -> fmt::Result {
            let end = self.used + value.len();
            self.bytes
                .get_mut(self.used..end)
                .ok_or(fmt::Error)?
                .copy_from_slice(value.as_bytes());
            self.used = end;
            Ok(())
        }
    }
    let mut line = Line {
        bytes: [0; 256],
        used: 0,
    };
    if line.write_fmt(args).is_ok()
        && let Ok(text) = core::str::from_utf8(&line.bytes[..line.used])
    {
        rtt_target::rprintln!("{}", text);
    }
}
static LOW: AtomicU32 = AtomicU32::new(0);
static HIGH: AtomicU32 = AtomicU32::new(0);
static TOP: AtomicU32 = AtomicU32::new(0);
static CALLS: AtomicU32 = AtomicU32::new(0);
static CYCLES: AtomicU32 = AtomicU32::new(0);
static MAX: AtomicU32 = AtomicU32::new(0);
static MMS_CALLS: AtomicU32 = AtomicU32::new(0);
static MMS_CYCLES: AtomicU32 = AtomicU32::new(0);
static MMS_MAX: AtomicU32 = AtomicU32::new(0);
static SCHEMA_CALLS: AtomicU32 = AtomicU32::new(0);
static SCHEMA_CYCLES: AtomicU32 = AtomicU32::new(0);
static SCHEMA_MAX: AtomicU32 = AtomicU32::new(0);
const PAINT: u32 = 0xa55a_b33b;
unsafe extern "C" {
    static _stack_end: u8;
    static _stack_start: u8;
}
/// Call before enabling interrupts. Paint only unused stack below the live frame,
/// retaining an additional 1 KiB guard; never touch static data, DMA or live locals.
pub fn initialize(core: &mut cortex_m::Peripherals) {
    core.DCB.enable_trace();
    // Cortex-M7 software lock must be opened before CTRL/CYCCNT writes.
    cortex_m::peripheral::DWT::unlock();
    core.DWT.enable_cycle_counter();
    let before = now();
    cortex_m::asm::delay(100);
    assert!(now() != before, "DWT counter unavailable");
    let low = core::ptr::addr_of!(_stack_end) as u32;
    let top = core::ptr::addr_of!(_stack_start) as u32;
    let high = cortex_m::register::msp::read().saturating_sub(1024) & !3;
    assert!(low >= 0x2000_0000 && low <= high && high < top && top <= 0x2005_0000);
    for address in (low..high).step_by(4) {
        // SAFETY: linker/stack bounds above fence unused aligned SRAM, before interrupts.
        unsafe {
            (address as *mut u32).write_volatile(PAINT);
        }
    }
    LOW.store(low, Ordering::Relaxed);
    HIGH.store(high, Ordering::Relaxed);
    TOP.store(top, Ordering::Relaxed);
}
pub fn now() -> u32 {
    cortex_m::peripheral::DWT::cycle_count()
}
#[cfg(feature = "ied")]
pub fn poll(start: u32) {
    let elapsed = now().wrapping_sub(start);
    CALLS.fetch_add(1, Ordering::Relaxed);
    CYCLES.fetch_add(elapsed, Ordering::Relaxed);
    MAX.fetch_max(elapsed, Ordering::Relaxed);
}
#[cfg(feature = "ied-services")]
pub fn mms(start: u32, operation: u32) {
    let elapsed = now().wrapping_sub(start);
    if operation == 6 {
        SCHEMA_CALLS.fetch_add(1, Ordering::Relaxed);
        SCHEMA_CYCLES.fetch_add(elapsed, Ordering::Relaxed);
        SCHEMA_MAX.fetch_max(elapsed, Ordering::Relaxed);
    }
    MMS_CALLS.fetch_add(1, Ordering::Relaxed);
    MMS_CYCLES.fetch_add(elapsed, Ordering::Relaxed);
    let previous = MMS_MAX.fetch_max(elapsed, Ordering::Relaxed);
    if elapsed > previous && elapsed > 2_000_000 {
        log(format_args!(
            "MMS_PEAK service={} dispatch_cycles={}",
            operation, elapsed
        ));
    }
}
/// DWT samples include interrupt interference; Flash uses I-cache, with D-cache off. Painted stack is
/// an observed conservative watermark for this workload, not a worst-case proof.
pub fn emit() {
    let schema_calls = SCHEMA_CALLS.swap(0, Ordering::Relaxed);
    let schema_cycles = SCHEMA_CYCLES.swap(0, Ordering::Relaxed);
    if schema_calls != 0 {
        log(format_args!(
            "SCHEMA_METRICS calls={} dispatch_cycles_mean={} dispatch_cycles_max={}",
            schema_calls,
            schema_cycles / schema_calls,
            SCHEMA_MAX.load(Ordering::Relaxed)
        ));
    }
    let mms_calls = MMS_CALLS.swap(0, Ordering::Relaxed);
    let mms_cycles = MMS_CYCLES.swap(0, Ordering::Relaxed);
    if mms_calls != 0 {
        log(format_args!(
            "MMS_METRICS calls={} dispatch_cycles_mean={} dispatch_cycles_max={}",
            mms_calls,
            mms_cycles / mms_calls,
            MMS_MAX.load(Ordering::Relaxed)
        ));
    }
    let count = CALLS.swap(0, Ordering::Relaxed);
    let cycles = CYCLES.swap(0, Ordering::Relaxed);
    let max = MAX.load(Ordering::Relaxed);
    let mut boundary = HIGH.load(Ordering::Relaxed);
    for address in (LOW.load(Ordering::Relaxed)..boundary).step_by(4) {
        // SAFETY: initialize recorded the fenced unused stack region; reads are nonmutating.
        if unsafe { (address as *const u32).read_volatile() } != PAINT {
            boundary = address;
            break;
        }
    }
    log(format_args!(
        "METRICS poll_count={} poll_cycles_mean={} poll_cycles_max={} stack_observed_bytes={}",
        count,
        if count == 0 { 0 } else { cycles / count },
        max,
        TOP.load(Ordering::Relaxed).saturating_sub(boundary)
    ));
}
