//! Periodic SV stays independent of cooperative MMS execution; no heap or second codec.
use super::{port::Port, protocol};
use core::{
    cell::RefCell,
    sync::atomic::{AtomicU32, Ordering},
};
use cortex_m::interrupt::{Mutex, free};
use openiec61850_platform::{EthernetPort, PeriodicDeadline};
#[cfg(feature = "sv-tim2")]
use stm32f7::stm32f7x6::interrupt;

include!(concat!(env!("OUT_DIR"), "/sv_batch.rs"));
fn period_cycles(cpu_hz: u32) -> u64 {
    u64::from(cpu_hz) * u64::from(ASDUS) / u64::from(SAMPLE_HZ)
}

struct Sampler {
    clock: PeriodicDeadline,
    last_cycles: u32,
    elapsed_cycles: u64,
    sample: u16,
    previous_cycles: Option<u32>,
    timing: Timing,
}
#[derive(Clone, Copy)]
struct Timing {
    count: u32,
    sum: u64,
    min: u32,
    max: u32,
    within: u32,
    cpu_hz: u32,
}
impl Timing {
    const fn new(cpu_hz: u32) -> Self {
        Self {
            count: 0,
            sum: 0,
            min: u32::MAX,
            max: 0,
            within: 0,
            cpu_hz,
        }
    }
}
static STATE: Mutex<RefCell<Option<Sampler>>> = Mutex::new(RefCell::new(None));
static SENT: AtomicU32 = AtomicU32::new(0);
static RETRY: AtomicU32 = AtomicU32::new(0);
static MISSED: AtomicU32 = AtomicU32::new(0);
static LATENESS: AtomicU32 = AtomicU32::new(0);

#[cfg(feature = "sv-tim2")]
type SvTimer = stm32_eth::hal::timer::CounterHz<stm32_eth::stm32::TIM2>;
#[cfg(feature = "sv-tim2")]
static TIMER: Mutex<RefCell<Option<SvTimer>>> = Mutex::new(RefCell::new(None));

#[cfg(feature = "sv-tim2")]
pub fn start_timer(tim: stm32_eth::stm32::TIM2, clocks: &stm32_eth::hal::rcc::Clocks) {
    use fugit::RateExtU32;
    use stm32_eth::hal::timer::{Event, Timer};
    // The experimental timer wakes every 100 µs; DWT still defines the SV phase.
    let wake_hz = if SAMPLE_HZ == protocol::RATE {
        10_000
    } else {
        u32::from(SAMPLE_HZ / ASDUS)
    };
    assert_eq!(
        clocks.timclk1().raw() % wake_hz,
        0,
        "TIM2 must divide its input clock exactly"
    );
    let mut timer = Timer::new(tim, clocks).counter_hz();
    timer.start(wake_hz.Hz()).unwrap();
    timer.clear_interrupt(Event::Update);
    timer.listen(Event::Update);
    free(|cs| TIMER.borrow(cs).replace(Some(timer)));
    unsafe { cortex_m::peripheral::NVIC::unmask(stm32_eth::stm32::Interrupt::TIM2) };
}

#[cfg(feature = "sv-tim2")]
#[interrupt]
fn TIM2() {
    use stm32_eth::hal::timer::Event;
    free(|cs| {
        TIMER
            .borrow(cs)
            .borrow_mut()
            .as_mut()
            .unwrap()
            .clear_interrupt(Event::Update);
    });
    tick();
}

pub fn start(cpu_hz: u32) {
    free(|cs| {
        let mut state = STATE.borrow(cs).borrow_mut();
        assert!(state.is_none(), "SV sampler already started");
        let period = period_cycles(cpu_hz);
        *state = Some(Sampler {
            clock: PeriodicDeadline::new(period, period).unwrap(),
            last_cycles: cortex_m::peripheral::DWT::cycle_count(),
            elapsed_cycles: 0,
            sample: 0,
            previous_cycles: None,
            timing: Timing::new(cpu_hz),
        });
    });
}

/// Start a new interval window before allowing DMA after PHY recovery.
/// Preserve the publication schedule and lifetime missed/retry counters.
#[cfg(feature = "phy-recovery")]
pub fn link_recovered() {
    free(|cs| {
        if let Some(state) = STATE.borrow(cs).borrow_mut().as_mut() {
            state.previous_cycles = None;
            state.timing = Timing::new(state.timing.cpu_hz);
        }
    });
}
/// Called by the selected timer ISR. DMA access and SV encoding are bounded;
/// ordinary MMS and raw receive callbacks remain outside interrupt-masked sections.
pub fn tick() {
    free(|cs| {
        let mut state = STATE.borrow(cs).borrow_mut();
        let Some(state) = state.as_mut() else {
            return;
        };
        // SysTick wakes the sampler, but delayed interrupts cannot move its phase.
        let cycles = cortex_m::peripheral::DWT::cycle_count();
        state.elapsed_cycles += u64::from(cycles.wrapping_sub(state.last_cycles));
        state.last_cycles = cycles;
        let now = state.elapsed_cycles;
        if !state.clock.due(now).expect("SV clock") {
            return;
        }
        let mut packet = [0; if ASDUS <= 2 {
            256
        } else {
            protocol::SV_FRAME_CAPACITY
        }];
        let n = protocol::sv_batch_at_rate::<{ ASDUS as usize }>(
            protocol::BOARD,
            state.sample,
            SAMPLE_HZ,
            &mut packet,
        );
        if Port.transmit(&packet[..n]).is_err() {
            RETRY.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // DWT observes actual successful DMA admission, independently of SysTick
        // and Windows packet delivery. Consecutive samples are far below its wrap.
        let cycles = cortex_m::peripheral::DWT::cycle_count();
        if let Some(previous) = state.previous_cycles.replace(cycles) {
            let interval = cycles.wrapping_sub(previous);
            let timing = &mut state.timing;
            timing.count += 1;
            timing.sum += u64::from(interval);
            timing.min = timing.min.min(interval);
            timing.max = timing.max.max(interval);
            if u64::from(interval) <= period_cycles(timing.cpu_hz) + u64::from(timing.cpu_hz / 2000)
            {
                timing.within += 1;
            }
        }
        let tick = state.clock.complete(now).expect("SV deadline");
        MISSED.fetch_add(
            u32::try_from(tick.missed).expect("SV missed counter"),
            Ordering::Relaxed,
        );
        LATENESS.fetch_max(
            u32::try_from(tick.lateness / u64::from(state.timing.cpu_hz / 1000))
                .expect("SV late counter"),
            Ordering::Relaxed,
        );
        state.sample = protocol::next_count(state.sample, ASDUS, SAMPLE_HZ);
        SENT.fetch_add(1, Ordering::Relaxed);
    });
}
pub fn emit_timing() {
    let timing = free(|cs| STATE.borrow(cs).borrow().as_ref().map(|s| s.timing));
    if let Some(t) = timing.filter(|t| t.count != 0) {
        super::metrics::log(format_args!(
            "SV_CYCLES count={} sum={} min={} max={} within={} cpu_hz={}",
            t.count, t.sum, t.min, t.max, t.within, t.cpu_hz
        ));
    }
}
pub fn counters() -> (u32, u32, u32, u32) {
    (
        SENT.load(Ordering::Relaxed),
        RETRY.load(Ordering::Relaxed),
        MISSED.load(Ordering::Relaxed),
        LATENESS.load(Ordering::Relaxed),
    )
}
