#include <bastion/kernel.h>
#include <bastion/arch.h>

/* Compiled with -fno-stack-protector */
uint64_t __stack_chk_guard = 0x595E9FBD94FDA766ULL;

void stack_guard_init(uint64_t seed) {
    uint64_t canary = seed ^ 0xA5A5F0F05A5A0F0FULL;
    /* Keep lowest byte zero to frustrate C string-copy overwrites */
    canary &= ~0xFFULL;
    if (canary == 0) canary = 0xD4B7C2A9E1F35800ULL;
    __stack_chk_guard = canary;
}

NORETURN void __stack_chk_fail(void) {
    kernel_panic("STACK SMASHING DETECTED (__stack_chk_fail)", NULL);
}
