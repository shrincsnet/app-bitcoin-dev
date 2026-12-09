/*
  Memory of the QEMU machine mps2-an505 (Cortex-M33), which stands in for the device: the
  secure aliases of its code and data memories. QEMU loads every section at its address, so
  nothing has to be copied at reset.
*/
MEMORY
{
    CODE (rx) : ORIGIN = 0x10000000, LENGTH = 4M
    RAM  (rw) : ORIGIN = 0x38000000, LENGTH = 2M
}

ENTRY(Reset_Handler)

SECTIONS
{
    .text :
    {
        KEEP(*(.vectors))
        *(.text .text.*)
        *(.rodata .rodata.*)
    } > CODE

    .data :
    {
        *(.data .data.*)
    } > RAM

    .bss (NOLOAD) :
    {
        *(.bss .bss.*)
        *(COMMON)
    } > RAM

    /* As large as the stack of the app. */
    .stack (NOLOAD) :
    {
        . = ALIGN(8);
        __stack_bottom = .;
        . += 0x4000;
        __stack_top = .;
    } > RAM

    /DISCARD/ :
    {
        *(.ARM.exidx*)
        *(.ARM.extab*)
    }
}
