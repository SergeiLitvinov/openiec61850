/* RAM-only IED: CPU data/stack in DTCM, executable code in SRAM1/2,
 * and Ethernet DMA rings in a separate DMA-accessible SRAM region.
 * The RAM loader initializes .dma, including singleton ownership flags.
 */
MEMORY
{
  FLASH : ORIGIN = 0x20010000, LENGTH = 240K
  RAM   : ORIGIN = 0x20000000, LENGTH = 64K
  DMA   : ORIGIN = 0x2004c000, LENGTH = 16K
}
SECTIONS
{
  .dma : ALIGN(32)
  {
    *(.dma .dma.*);
    . = ALIGN(32);
  } > DMA
}
/* cortex-m-rt deliberately extends __ebss after INSERT AFTER .bss.
 * A different memory region there would zero through executable SRAM.
 */
INSERT BEFORE .bss;
ASSERT(SIZEOF(.dma) <= LENGTH(DMA), "Ethernet DMA storage exceeds SRAM allocation");
ASSERT(__sbss >= ORIGIN(RAM) && __ebss <= ORIGIN(RAM) + LENGTH(RAM), "BSS startup zeroing must stay in DTCM");
ASSERT(__sdata >= ORIGIN(RAM) && __edata <= ORIGIN(RAM) + LENGTH(RAM), "Data startup copy must stay in DTCM");
