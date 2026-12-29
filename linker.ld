/* BastionOS x86_64 Higher-Half Linker Script
 * Physical load base: 2 MiB (0x00200000)
 * Virtual kernel base: 0xFFFFFFFF80000000 (top 2 GiB, -mcmodel=kernel)
 * Strict 4 KiB page-aligned sections for W^X enforcement.
 */

OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

KERNEL_VIRT_BASE = 0xFFFFFFFF80000000;
KERNEL_PHYS_BASE = 0x00200000;

SECTIONS
{
    /* Low physical trampoline (.boot): Multiboot2 header + 32->64 switch */
    . = KERNEL_PHYS_BASE;
    __kernel_phys_start = .;

    .boot ALIGN(4096) :
    {
        KEEP(*(.multiboot2))
        *(.boot.text)
        *(.boot.rodata)
        *(.boot.data)
    }

    .boot.bss ALIGN(4096) (NOLOAD) :
    {
        __boot_bss_start = .;
        *(.boot.bss)
        __boot_bss_end = .;
    }

    . = ALIGN(4096);
    __boot_end = .;

    /* Move to higher-half virtual addressing while keeping contiguous LMA */
    . += KERNEL_VIRT_BASE;

    .text ALIGN(4096) : AT(ADDR(.text) - KERNEL_VIRT_BASE)
    {
        __text_start = .;
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    }

    .rodata ALIGN(4096) : AT(ADDR(.rodata) - KERNEL_VIRT_BASE)
    {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4096);
        __rodata_end = .;
    }

    .data ALIGN(4096) : AT(ADDR(.data) - KERNEL_VIRT_BASE)
    {
        __data_start = .;
        *(.data .data.*)
        . = ALIGN(4096);
        __data_end = .;
    }

    .bss ALIGN(4096) : AT(ADDR(.bss) - KERNEL_VIRT_BASE)
    {
        __bss_start = .;
        *(COMMON)
        *(.bss .bss.*)
        . = ALIGN(4096);
        __bss_end = .;
    }

    __kernel_virt_end = .;
    __kernel_phys_end = . - KERNEL_VIRT_BASE;

    /DISCARD/ :
    {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
        *(.gnu.hash)
    }
}
