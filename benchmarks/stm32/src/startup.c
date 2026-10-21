/* Minimal Cortex-M4 startup: vector table, .data/.bss init, FPU enable, call main. */
#include <stdint.h>

extern uint32_t _estack, _sidata, _sdata, _edata, _sbss, _ebss;
extern int main(void);
void Reset_Handler(void);
void Default_Handler(void) { for (;;) { } }
void HardFault_Handler(void);                      /* defined in main.c: prints and halts */

void NMI_Handler(void)        __attribute__((weak, alias("Default_Handler")));

void SysTick_Handler(void)    __attribute__((weak, alias("Default_Handler")));   /* used by the energy-loop wait only */

/* every fault (MemManage, BusFault, UsageFault too) goes to the same handler, which prints and halts */
__attribute__((section(".isr_vector"), used))
void (*const vectors[16])(void) = {
    (void (*)(void))&_estack,
    Reset_Handler, NMI_Handler, HardFault_Handler, HardFault_Handler, HardFault_Handler, HardFault_Handler,
    0, 0, 0, 0, 0, 0, 0, 0,        /* reserved, SVC, DebugMon, reserved, PendSV */
    SysTick_Handler,
};

void Reset_Handler(void)
{
    *(volatile uint32_t *)0xE000ED88 |= (0xFu << 20);            /* CPACR: enable FPU (CP10/CP11) */
    for (uint32_t *s = &_sidata, *d = &_sdata; d < &_edata;) *d++ = *s++;
    for (uint32_t *d = &_sbss; d < &_ebss;) *d++ = 0;
    main();
    for (;;) { }
}
