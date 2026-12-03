/* Autonomous STM32F746NG IED image. Code/constants live in internal Flash.
 * CPU data/stack and Ethernet DMA singletons use DMA-accessible SRAM1/2.
 * The original cortex-m-rt Reset copies .data and zeros the whole .bss,
 * including singleton ownership flags, on every boot without a debugger.
 */
MEMORY
{
  FLASH : ORIGIN = 0x08000000, LENGTH = 1024K
  RAM   : ORIGIN = 0x20010000, LENGTH = 256K
}
ASSERT(__sbss >= ORIGIN(RAM) && __ebss <= ORIGIN(RAM) + LENGTH(RAM), "BSS must stay in DMA-accessible SRAM");
ASSERT(__sdata >= ORIGIN(RAM) && __edata <= ORIGIN(RAM) + LENGTH(RAM), "Initialized data must stay in SRAM");
ASSERT(__sidata >= ORIGIN(FLASH) && __sidata + SIZEOF(.data) <= ORIGIN(FLASH) + LENGTH(FLASH), "Data load image must stay in Flash");
