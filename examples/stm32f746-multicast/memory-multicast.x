/* RAM-only image: neither the loader nor this example needs internal Flash writes.
 * STM32F746 SRAM1/2: 0x20010000..0x20050000. DTCM is deliberately unused for DMA.
 * cortex-m-rt uses FLASH for vector/code and RAM for initialized data/BSS/stack.
 */
MEMORY
{
  FLASH : ORIGIN = 0x20010000, LENGTH = 128K
  RAM   : ORIGIN = 0x20030000, LENGTH = 128K
}
