#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};
use cortex_m::{Peripherals as Core, peripheral::syst::SystClkSource};
use cortex_m_rt::entry;
use cortex_m_rt::exception;
use fugit::RateExtU32;
use ieee802_3_miim::{
    Phy,
    phy::{PhySpeed, lan87xxa::LAN8742A},
};
#[cfg(not(any(feature = "goose-rx-capture", feature = "grant-lab")))]
use openiec61850_ethernet::goose::{GoosePublisher, GoosePublisherConfig};
#[cfg(not(feature = "grant-lab"))]
use openiec61850_platform::EthernetPort;
#[cfg(not(feature = "goose-driver"))]
use panic_rtt_target as _;
use stm32_eth::{
    EthPins,
    dma::TxRingEntry,
    hal::{gpio::GpioExt, rcc::RccExt},
    mac::Speed,
};
#[cfg(feature = "gmac64-bench")]
mod gmac64_bench;
#[cfg(feature = "goose-driver")]
mod goose_tx;
#[cfg(feature = "ied")]
mod ied;
#[cfg_attr(
    any(feature = "goose-rx-capture", feature = "grant-lab"),
    allow(dead_code)
)]
mod metrics;
mod port;
#[path = "../../../crates/openiec61850-ethernet/examples/support/stm32_profile.rs"]
#[cfg_attr(
    any(feature = "goose-rx-capture", feature = "grant-lab"),
    allow(dead_code)
)]
mod protocol;
#[cfg(feature = "cold-native")]
mod replay_nor;
#[cfg(feature = "routed-lab")]
mod routed;
#[cfg(feature = "goose-rx-capture")]
mod rx_capture;
#[cfg_attr(
    any(feature = "goose-rx-capture", feature = "grant-lab"),
    allow(dead_code)
)]
mod sampling;
#[cfg(feature = "cold-native")]
mod sdram_rx;
#[cfg(all(feature = "missed-revoke", not(feature = "cold-grant")))]
static CARRIER: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
static TICKS: AtomicU32 = AtomicU32::new(0);
#[exception]
fn SysTick() {
    TICKS.fetch_add(1, Ordering::Relaxed);
    #[cfg(not(any(feature = "sv-tim2", feature = "goose-rx-capture")))]
    sampling::tick();
}

fn milliseconds() -> u64 {
    u64::from(TICKS.load(Ordering::Relaxed))
}

fn mac_speed(speed: PhySpeed) -> Speed {
    match speed {
        PhySpeed::HalfDuplexBase10T => Speed::HalfDuplexBase10T,
        PhySpeed::FullDuplexBase10T => Speed::FullDuplexBase10T,
        PhySpeed::HalfDuplexBase100Tx => Speed::HalfDuplexBase100Tx,
        PhySpeed::FullDuplexBase100Tx => Speed::FullDuplexBase100Tx,
    }
}

#[entry]
fn main() -> ! {
    #[cfg(not(any(feature = "goose-rx-capture", feature = "gmac64-bench")))]
    rtt_target::rtt_init_print!();
    #[cfg(all(
        feature = "gmac64-bench",
        not(any(feature = "cold-grant", feature = "cold-native"))
    ))]
    let management = gmac64_bench::channel();
    #[cfg(all(
        feature = "gmac64-bench",
        not(feature = "cold-grant"),
        any(not(feature = "native-pull"), feature = "missed-revoke")
    ))]
    let mut management = management;
    #[cfg(feature = "goose-rx-capture")]
    rx_capture::initialize();
    #[cfg(feature = "cold-grant")]
    rtt_target::rtt_init_print!();
    let execution = if cfg!(feature = "ied-flash") {
        "Flash"
    } else {
        "RAM-only"
    };
    rtt_target::rprintln!("{} STM32F746: configuring clocks and RMII", execution);
    let p = stm32_eth::stm32::Peripherals::take().unwrap();
    let mut core = Core::take().unwrap();
    metrics::initialize(&mut core);
    // DMA rings/data remain uncached. Instructions are immutable after startup.
    core.SCB.disable_icache();
    core.SCB.disable_dcache(&mut core.CPUID);
    let fast_clock = cfg!(any(feature = "ied-flash", feature = "native-pull"))
        || sampling::SAMPLE_HZ > protocol::RATE;
    if fast_clock {
        core.SCB.enable_icache();
    }
    rtt_target::rprintln!("CACHE instruction={} data=false", fast_clock);
    let cpu_mhz = if fast_clock { 216 } else { 96 };
    let clock_builder = p
        .RCC
        .constrain()
        .cfgr
        .sysclk(cpu_mhz.MHz())
        .hclk(cpu_mhz.MHz());
    // MB1191 X2 supplies 25 MHz to both MCU and PHY (UM1907). HSI is not
    // an accurate sample-rate reference; use the board oscillator for timing checks.
    #[cfg(any(feature = "ied-flash", feature = "board-hse"))]
    let clock_builder = clock_builder.hse(stm32_eth::hal::rcc::HSEClock::new(
        25.MHz(),
        stm32_eth::hal::rcc::HSEClockMode::Bypass,
    ));
    #[cfg(any(feature = "ied-services", feature = "native-pull"))]
    let clock_builder = clock_builder.use_pll48clk(stm32_eth::hal::rcc::PLL48CLK::Pllq);
    let clocks = clock_builder.freeze();
    assert_eq!(clocks.sysclk().raw(), cpu_mhz * 1_000_000);
    rtt_target::rprintln!(
        "CLOCK cpu_hz={} ahb_hz={} source={}",
        clocks.sysclk().raw(),
        clocks.hclk().raw(),
        if cfg!(any(feature = "ied-flash", feature = "board-hse")) {
            "HSE25"
        } else {
            "HSI"
        }
    );
    core.SYST.set_clock_source(SystClkSource::Core);
    core.SYST.set_reload(clocks.hclk().raw() / 1000 - 1);
    core.SYST.clear_current();
    core.SYST.enable_interrupt();
    core.SYST.enable_counter();
    #[cfg(all(
        feature = "ied-services",
        any(
            not(feature = "native-pull"),
            feature = "cold-grant",
            feature = "missed-revoke"
        )
    ))]
    let boot_entropy = ied::boot_entropy(p.RNG);
    #[cfg(all(
        feature = "ied-services",
        any(
            not(feature = "native-pull"),
            feature = "cold-grant",
            feature = "missed-revoke"
        )
    ))]
    let brcb_epoch =
        (u64::from_be_bytes(boot_entropy[..8].try_into().unwrap()) & 0x7fff_ffff_ffff_ffff).max(1);
    #[cfg(all(
        feature = "ied-services",
        any(
            not(feature = "native-pull"),
            feature = "cold-grant",
            feature = "missed-revoke"
        )
    ))]
    rtt_target::rprintln!("BRCB volatile epoch={:016x}", brcb_epoch);
    #[cfg(all(
        feature = "ied",
        any(
            not(feature = "ied-services"),
            all(
                feature = "native-pull",
                not(any(feature = "cold-grant", feature = "missed-revoke"))
            )
        )
    ))]
    let brcb_epoch = 1;
    let a = p.GPIOA.split();
    let c = p.GPIOC.split();
    let g = p.GPIOG.split();
    let i = p.GPIOI.split();
    #[cfg(not(feature = "goose-rx-capture"))]
    let button = i.pi11.into_pull_down_input();
    let mut led = i.pi1.into_push_pull_output();
    led.set_low();
    let pins = EthPins {
        ref_clk: a.pa1,
        crs: a.pa7,
        tx_en: g.pg11,
        tx_d0: g.pg13,
        tx_d1: g.pg14,
        rx_d0: c.pc4,
        rx_d1: c.pc5,
    };
    // DTCM is not reachable by Ethernet DMA. The IED linker script places these
    // owned singletons in SRAM; multicast and Flash IED keep them in SRAM BSS.
    #[cfg(feature = "cold-native")]
    let (rx, nor) = {
        use stm32_eth::hal::{fmc::FmcExt, gpio::Speed};
        let d = p.GPIOD.split();
        let e = p.GPIOE.split();
        let f = p.GPIOF.split();
        let h = p.GPIOH.split();
        macro_rules! pins {
            ($($pin:expr),+) => {
                ($($pin.into_push_pull_output().set_speed(Speed::VeryHigh)
                    .into_alternate().internal_pull_up(true)),+)
            };
        }
        let memory_pins = pins!(
            f.pf0, f.pf1, f.pf2, f.pf3, f.pf4, f.pf5, f.pf12, f.pf13, f.pf14, f.pf15, g.pg0, g.pg1,
            g.pg4, g.pg5, d.pd14, d.pd15, d.pd0, d.pd1, e.pe7, e.pe8, e.pe9, e.pe10, e.pe11,
            e.pe12, e.pe13, e.pe14, e.pe15, d.pd8, d.pd9, d.pd10, e.pe0, e.pe1, c.pc3, g.pg8,
            g.pg15, h.ph3, f.pf11, h.ph5
        );
        let controller = p.FMC.sdram(memory_pins, sdram_rx::DiscoveryChip, &clocks);
        let b = p.GPIOB.split();
        let _qspi_pins = (
            b.pb2.into_alternate::<9>().set_speed(Speed::VeryHigh),
            b.pb6
                .into_alternate::<10>()
                .internal_pull_up(true)
                .set_speed(Speed::VeryHigh),
            d.pd11.into_alternate::<9>().set_speed(Speed::VeryHigh),
            d.pd12.into_alternate::<9>().set_speed(Speed::VeryHigh),
            d.pd13.into_alternate::<9>().internal_pull_up(true),
            e.pe2.into_alternate::<9>().internal_pull_up(true),
        );
        (
            sdram_rx::initialize(controller, &mut core.MPU),
            replay_nor::Nor::new(p.QUADSPI),
        )
    };
    #[cfg(not(feature = "cold-native"))]
    let rx = cortex_m::singleton!(#[cfg_attr(all(feature = "ied", not(feature = "ied-flash")), unsafe(link_section = ".dma"))]
        RX: [stm32_eth::dma::RxRingEntry; 4] = Default::default())
    .unwrap();
    let tx = cortex_m::singleton!(#[cfg_attr(all(feature = "ied", not(feature = "ied-flash")), unsafe(link_section = ".dma"))]
        TX: [TxRingEntry; 4] = Default::default())
    .unwrap();
    let parts = stm32_eth::new_with_mii(
        stm32_eth::PartsIn {
            mac: p.ETHERNET_MAC,
            mmc: p.ETHERNET_MMC,
            dma: p.ETHERNET_DMA,
            #[cfg(any(feature = "goose-rx-hardware", feature = "cold-native"))]
            ptp: p.ETHERNET_PTP,
        },
        rx,
        tx,
        clocks,
        pins,
        a.pa2.into_alternate::<11>(),
        c.pc1.into_alternate::<11>(),
    )
    .unwrap();
    // Negotiate the actual Discovery PHY before admitting any DMA transmission.
    // Faster boot must not depend on time spent constructing the SCL model.
    let mut phy = LAN8742A::new(parts.mac, 0);
    phy.phy_init();
    let link_deadline = milliseconds().checked_add(5000).unwrap();
    while !phy.link_established() {
        assert!(milliseconds() < link_deadline, "LAN8742A link timeout");
    }
    let initial_speed = mac_speed(phy.link_speed().expect("LAN8742A link speed"));
    phy.get_miim().set_speed(initial_speed);
    rtt_target::rprintln!("PHY negotiated {:?}", initial_speed);
    #[cfg(feature = "phy-recovery")]
    let (mut link, mut next_link_check) = (Some(initial_speed), milliseconds() + 100);
    #[cfg(feature = "phy-recovery-stress")]
    let mut restart_at = Some(
        milliseconds()
            + if cfg!(feature = "ied-services") {
                30_000
            } else {
                5000
            },
    );
    #[cfg(all(feature = "phy-recovery-stress", feature = "ied-services"))]
    let mut power_up_at = None;
    #[cfg(feature = "phy-recovery-stress")]
    let mut recovered_at = None;
    let mut port = port::Port::attach(parts.dma);
    #[cfg(all(feature = "gmac64-bench", not(feature = "grant-lab")))]
    gmac64_bench::measure(&mut management, clocks.hclk().raw(), &mut port);
    #[cfg(all(feature = "missed-revoke", not(feature = "cold-grant")))]
    let grant = ied::grant::Lab::provision(&mut management);
    #[cfg(all(
        feature = "grant-lab",
        not(any(
            feature = "cold-grant",
            feature = "missed-revoke",
            feature = "native-pull"
        ))
    ))]
    let grant = gmac64_bench::commission(&mut management);
    #[cfg(all(
        feature = "native-pull",
        not(any(feature = "missed-revoke", feature = "cold-grant"))
    ))]
    #[cfg(not(feature = "cold-native"))]
    let grant = ied::grant::Lab::provision(management, p.RNG);
    #[cfg(feature = "cold-native")]
    let grant = ied::grant::Lab::cold(p.FLASH, p.RNG, nor);
    #[cfg(feature = "cold-grant")]
    let grant = ied::grant::Lab::cold(boot_entropy);
    #[cfg(all(feature = "missed-revoke", not(feature = "cold-grant")))]
    let (mut link_command, mut next_phy_poll) = (None, 0);
    #[cfg(feature = "grant-lab")]
    ied::run(
        &mut port,
        &mut |_, _, _| {
            #[cfg(all(feature = "missed-revoke", not(feature = "cold-grant")))]
            {
                // USB RTT remains reachable while the RMII transceiver is powered down.
                let mut command = [0];
                if management.read(&mut command) == 1 {
                    match command[0] {
                        b'D' => {
                            phy.modify_bcr(|control| {
                                control.set_power_down(true);
                            });
                            link_command = Some(false);
                        }
                        b'L' => {
                            ied::grant::DROP_NEXT_OFFER.store(true, Ordering::Relaxed);
                            rtt_target::rprintln!("BOARD LOSS ARMED");
                        }
                        b'Q' => {
                            if !phy.link_established() {
                                rtt_target::rprintln!("BOARD PHY STILL DOWN");
                            }
                        }
                        b'U' => {
                            phy.modify_bcr(|control| {
                                control
                                    .set_power_down(false)
                                    .set_autonegotiation(true)
                                    .restart_autonegotiation();
                            });
                            link_command = Some(true);
                        }
                        _ => (),
                    }
                }
                let now = milliseconds();
                if link_command.is_some() || now >= next_phy_poll {
                    CARRIER.store(phy.link_established(), Ordering::Relaxed);
                    next_phy_poll = now + 10;
                }
                match link_command {
                    Some(false) if !CARRIER.load(Ordering::Relaxed) => {
                        rtt_target::rprintln!("BOARD PHY DOWN");
                        link_command = None;
                    }
                    Some(true) if CARRIER.load(Ordering::Relaxed) => {
                        if let Some(speed) = phy.link_speed() {
                            phy.get_miim().set_speed(mac_speed(speed));
                            rtt_target::rprintln!("BOARD PHY UP");
                            link_command = None;
                        }
                    }
                    _ => (),
                }
            }
            button.is_high()
        },
        brcb_epoch,
        grant,
    );
    #[cfg(feature = "goose-rx-capture")]
    {
        let mut received = [0; 1522];
        loop {
            let _ = port.receive(&mut received);
        }
    }
    #[cfg(not(any(feature = "goose-rx-capture", feature = "grant-lab")))]
    {
        let mut publisher = GoosePublisher::new(
            GoosePublisherConfig {
                minimum_interval_ms: 20,
                maximum_interval_ms: 1000,
                ..GoosePublisherConfig::default()
            },
            milliseconds(),
        )
        .unwrap();
        let mut packet = [0; 256];
        let mut next_status = 0u64;
        let (mut tx_goose, mut rx_goose, mut rx_sv, mut errors, mut busy) =
            (0u32, 0u32, 0u32, 0u32, 0u32);
        let (mut state, mut candidate, mut changed) = (false, false, 0u64);
        let n = protocol::sv(protocol::BOARD, 0, &mut packet);
        assert!(matches!(
            protocol::receive(&packet[..n], protocol::BOARD),
            Ok(Some(protocol::Message::Sv { count: 0 }))
        ));
        let g = publisher.poll(milliseconds()).unwrap().unwrap();
        let pending = protocol::goose(protocol::BOARD, g, state, &mut packet);
        assert!(matches!(
            protocol::receive(&packet[..pending], protocol::BOARD),
            Ok(Some(protocol::Message::Goose { .. }))
        ));
        rtt_target::rprintln!(
            "PASS MCU GOOSE/SV codec self-check; {}; no heap; SV={}Hz synthetic unsynchronized",
            execution,
            sampling::SAMPLE_HZ
        );
        #[cfg(not(feature = "goose-driver"))]
        let mut pending = pending;
        #[cfg(feature = "goose-driver")]
        let mut goose_tx = goose_tx::GooseTx::new();
        #[cfg(feature = "goose-driver-stress")]
        let mut lab_input = false;
        #[cfg(feature = "goose-driver-stress")]
        let _ = &button;
        sampling::start(clocks.hclk().raw());
        #[cfg(feature = "sv-tim2")]
        sampling::start_timer(p.TIM2, &clocks);
        let mut turn = |port: &mut port::Port, incoming: Result<Option<&[u8]>, ()>, now: u64| {
            #[cfg(feature = "phy-recovery-stress")]
            if restart_at.is_some_and(|deadline| now >= deadline) {
                restart_at = None;
                #[cfg(not(feature = "ied-services"))]
                {
                    let mut advertisement = phy.best_supported_advertisement();
                    if cfg!(feature = "phy-recovery-10mbps") {
                        advertisement.hd_100base_tx = false;
                        advertisement.fd_100base_tx = false;
                        advertisement.base100_t4 = false;
                    }
                    phy.set_autonegotiation_advertisement(advertisement);
                    rtt_target::rprintln!("PHY lab restart");
                }
                #[cfg(feature = "ied-services")]
                {
                    phy.modify_bcr(|control| {
                        control.set_power_down(true);
                    });
                    power_up_at = Some(now + 12_000);
                    rtt_target::rprintln!("PHY lab power down");
                }
            }
            #[cfg(all(feature = "phy-recovery-stress", feature = "ied-services"))]
            if power_up_at.is_some_and(|deadline| now >= deadline) {
                power_up_at = None;
                phy.modify_bcr(|control| {
                    control
                        .set_power_down(false)
                        .set_autonegotiation(true)
                        .restart_autonegotiation();
                });
            }
            #[cfg(feature = "phy-recovery")]
            if now >= next_link_check {
                next_link_check = now + 100;
                let negotiated = if phy.link_established() {
                    phy.link_speed().map(mac_speed)
                } else {
                    None
                };
                if negotiated != link {
                    port::Port::set_link_ready(false);
                    if let Some(speed) = negotiated {
                        phy.get_miim().set_speed(speed);
                        sampling::link_recovered();
                        port::Port::set_link_ready(true);
                        #[cfg(feature = "phy-recovery-stress")]
                        if restart_at.is_none() && link.is_none() {
                            recovered_at = Some(now);
                        }
                        rtt_target::rprintln!("PHY restored {:?}", speed);
                    } else {
                        rtt_target::rprintln!("PHY link down");
                    }
                    link = negotiated;
                }
            }
            // Millisecond counter wrap is an explicit end to this bounded demonstration.
            if now < next_status.saturating_sub(1000) {
                panic!("millisecond counter wrapped");
            }
            #[cfg(not(feature = "goose-driver-stress"))]
            let input = button.is_high();
            #[cfg(feature = "goose-driver-stress")]
            let input = lab_input;
            if input != candidate {
                candidate = input;
                changed = now;
            }
            #[cfg(not(feature = "goose-driver"))]
            let ready = pending == 0;
            #[cfg(feature = "goose-driver")]
            let ready = goose_tx.idle();
            if candidate != state && now.saturating_sub(changed) >= 30 && ready {
                state = candidate;
                #[cfg(not(feature = "goose-driver"))]
                publisher.state_changed(now).unwrap();
            }
            match incoming.map(|frame| frame.map(|bytes| protocol::receive(bytes, protocol::HOST)))
            {
                Ok(Some(Ok(Some(protocol::Message::Goose { state, .. })))) => {
                    rx_goose = rx_goose.saturating_add(1);
                    #[cfg(feature = "goose-driver-stress")]
                    {
                        lab_input = state;
                    }
                    if state {
                        led.set_high();
                    } else {
                        led.set_low();
                    }
                }
                Ok(Some(Ok(Some(
                    protocol::Message::Sv { .. } | protocol::Message::SvBatch { .. },
                )))) => {
                    rx_sv = rx_sv.saturating_add(1);
                }
                Err(()) | Ok(Some(Err(()))) => errors = errors.saturating_add(1),
                _ => (),
            }
            #[cfg(not(feature = "goose-driver"))]
            {
                if pending == 0 {
                    if let Some(meta) = publisher.poll(now).unwrap() {
                        pending = protocol::goose(protocol::BOARD, meta, state, &mut packet);
                    }
                }
                if pending != 0 {
                    if port.transmit(&packet[..pending]).is_ok() {
                        tx_goose = tx_goose.saturating_add(1);
                        pending = 0;
                    } else {
                        busy = busy.saturating_add(1);
                    }
                }
            }
            #[cfg(feature = "goose-driver")]
            match goose_tx.poll(port, now, state) {
                Some(true) => tx_goose = tx_goose.saturating_add(1),
                Some(false) => busy = busy.saturating_add(1),
                None => (),
            }
            if now >= next_status {
                #[cfg(feature = "phy-recovery-stress")]
                if let (Some(at), Some(speed)) = (recovered_at, link) {
                    rtt_target::rprintln!("PHY lab recovery confirmed ms={} speed={:?}", at, speed);
                }
                metrics::emit();
                sampling::emit_timing();
                #[cfg(feature = "ied-services")]
                ied::emit_report_status();
                let (tx_sv, sv_retry, missed_samples, max_sample_lateness) = sampling::counters();
                metrics::log(format_args!(
                    "SV_TIMING missed={} lateness_ms_max={}",
                    missed_samples, max_sample_lateness
                ));
                metrics::log(format_args!(
                    "ms={} tx_goose={} tx_sv={} rx_goose={} rx_sv={} errors={} tx_retry={} button={}",
                    now,
                    tx_goose,
                    tx_sv,
                    rx_goose,
                    rx_sv,
                    errors,
                    busy.saturating_add(sv_retry),
                    state
                ));
                next_status = now + 1000;
            }
            state
        };
        #[cfg(feature = "ied")]
        ied::run(
            &mut port,
            &mut turn,
            brcb_epoch,
            #[cfg(feature = "grant-lab")]
            grant,
        );
        #[cfg(all(feature = "routed-lab", not(feature = "ied")))]
        routed::run(&mut port, &mut turn);
        #[cfg(not(any(feature = "ied", feature = "routed-lab")))]
        {
            let mut received = [0; 1522];
            loop {
                let input = port
                    .receive(&mut received)
                    .map(|frame| frame.map(|f| f.bytes))
                    .map_err(|_| ());
                turn(&mut port, input, milliseconds());
            }
        }
    }
}
