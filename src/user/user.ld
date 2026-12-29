/* BastionOS Ring 3 ELF64 User Binary Linker Script (strict W^X aligned) */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

SECTIONS
{
    . = 0x0000000040000000;

    .text ALIGN(4096) : { *(.text .text.*) }
    .rodata ALIGN(4096) : { *(.rodata .rodata.*) }
    .data ALIGN(4096) : { *(.data .data.*) }
    .bss ALIGN(4096) : { *(.bss .bss.*) }

    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}
