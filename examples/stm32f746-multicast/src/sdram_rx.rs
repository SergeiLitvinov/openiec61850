//! Discovery board SDRAM holds DMA-owned receive buffers during single-bank Flash stalls.
use cortex_m::peripheral::MPU;
use embedded_hal::blocking::delay::DelayUs;
use stm32_eth::{dma::RxRingEntry, hal::fmc::FMC};
use stm32_fmc::{
    Sdram, SdramChip, SdramConfiguration, SdramTiming, devices::is42s32400f_6::Is42s32400f6,
};

pub struct DiscoveryChip;
impl SdramChip for DiscoveryChip {
    const MODE_REGISTER: u16 = Is42s32400f6::MODE_REGISTER;
    const TIMING: SdramTiming = Is42s32400f6::TIMING;
    // The Discovery connects the lower sixteen data lines of the 32-bit chip.
    const CONFIG: SdramConfiguration = SdramConfiguration {
        memory_data_width: 16,
        ..Is42s32400f6::CONFIG
    };
}

struct Delay;
impl DelayUs<u8> for Delay {
    fn delay_us(&mut self, us: u8) {
        cortex_m::asm::delay(u32::from(us) * 216);
    }
}

pub fn initialize(
    mut controller: Sdram<FMC, DiscoveryChip>,
    mpu: &mut MPU,
) -> &'static mut [RxRingEntry] {
    const COUNT: usize = 1024;
    const SDRAM_BYTES: usize = 8 << 20;
    const { assert!(core::mem::size_of::<RxRingEntry>() * COUNT <= SDRAM_BYTES) };
    let base = controller.init(&mut Delay) as *mut RxRingEntry;
    assert_eq!(base as usize, 0xc0000000);
    assert_eq!(mpu.ctrl.read(), 0);
    // Normal, shareable, non-cacheable, execute-never; default map elsewhere.
    // The FMC mapping would otherwise use Device semantics for unaligned frame copies.
    unsafe {
        mpu.rnr.write(0);
        mpu.rbar.write(base as u32);
        mpu.rasr
            .write((1 << 28) | (3 << 24) | (1 << 19) | (1 << 18) | (22 << 1) | 1);
        mpu.ctrl.write(5);
    }
    cortex_m::asm::dsb();
    cortex_m::asm::isb();
    // Exclusive, previously unused external RAM. Initialize every descriptor before
    // handing the slice to the sole Ethernet DMA owner.
    unsafe {
        for i in 0..COUNT {
            base.add(i).write(RxRingEntry::default());
        }
        core::slice::from_raw_parts_mut(base, COUNT)
    }
}
