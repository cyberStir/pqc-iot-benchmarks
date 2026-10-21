/*
 * PQC + classical micro-benchmark for the ST Nucleo-F446RE (STM32F446RE, Cortex-M4F), first pass.
 * Same operations, message, statistics protocol and CSV format as benchmarks/esp32-s3 and benchmarks/pico.
 *
 * PQC:       PQClean "clean" portable C (ML-KEM-768, ML-DSA-65, Falcon-512, SPHINCS+-SHA2-128f-simple)
 *            (no pqm4 assembly: the F446RE is not a pqm4 target, and the other boards also run portable C)
 * Classical: mbedTLS 3.6 (X25519, ECDSA P-256), generic C bignum with the Cortex-M asm multiply, static arena
 *
 * Bare metal, no HAL: 180 MHz from the ST-Link's 8 MHz MCO (HSI fallback), USART2 on the ST-Link virtual COM port
 * at 460800 baud, timing with the DWT cycle counter, no interrupts enabled. The benchmark runs on a static stack
 * placed at the bottom of SRAM (an overflow faults instead of corrupting data).
 *
 * Output (CSV lines): #META, C (self test), S (sample, CPU cycles), O (summary: n, stack), M (signature size),
 * E (error), #DONE.
 */
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stddef.h>

#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include "mbedtls/memory_buffer_alloc.h"

#include "randombytes.h"
#include <ml-kem-768/clean/api.h>
#include <ml-dsa-65/clean/api.h>
#include <falcon-512/clean/api.h>
#include <sphincs-sha2-128f-simple/clean/api.h>

#define CPU_HZ     180000000u
#define BAUD       460800u
/* Same protocol as the Pi benchmarks: up to 1000 trials, stop after 60 s once 10 are done (first pass: 200 / 5 / 20 s). */
#define MAX_TRIALS 1000
#define MIN_TRIALS 10
#define CAP_CYC    (60ull * CPU_HZ)
#define STACK_SIZE (84 * 1024)
#define MBED_HEAP  (10 * 1024)
#define PAINT      0xA5
#define HEADROOM   256

#define MSG_STR "PQC IoT benchmark test message - fixed length payload for signing" \
                "PQC IoT benchmark test message - fixed length payload for signing"
static const uint8_t MSG[] = MSG_STR;
#define MLEN (sizeof(MSG) - 1)

/* ----------------------------------- registers ---------------------------------------------- */
#define REG(a) (*(volatile uint32_t *)(a))
#define RCC_CR       REG(0x40023800)
#define RCC_PLLCFGR  REG(0x40023804)
#define RCC_CFGR     REG(0x40023808)
#define RCC_AHB1ENR  REG(0x40023830)
#define RCC_APB1ENR  REG(0x40023840)
#define PWR_CR       REG(0x40007000)
#define PWR_CSR      REG(0x40007004)
#define FLASH_ACR    REG(0x40023C00)
#define GPIOA_MODER  REG(0x40020000)
#define GPIOA_AFRL   REG(0x40020020)
#define USART2_SR    REG(0x40004400)
#define USART2_DR    REG(0x40004404)
#define USART2_BRR   REG(0x40004408)
#define USART2_CR1   REG(0x4000440C)
#define DEMCR        REG(0xE000EDFC)
#define DWT_CTRL     REG(0xE0001000)
#define DWT_CYCCNT   REG(0xE0001004)

static const char *clock_src = "hse";

static void clock_init(void)
{
    uint32_t t;
    RCC_CR |= (1u << 16) | (1u << 18);                          /* HSEON | HSEBYP (ST-Link MCO) */
    for (t = 0; t < 200000 && !(RCC_CR & (1u << 17)); t++) { }
    uint32_t src_hse = (RCC_CR & (1u << 17)) != 0;
    if (!src_hse) clock_src = "hsi";
    RCC_APB1ENR |= (1u << 28);                                  /* PWR clock */
    PWR_CR |= (3u << 14);                                       /* VOS scale 1 */
    PWR_CR |= (1u << 16);                                       /* over-drive enable */
    while (!(PWR_CSR & (1u << 16))) { }                         /* ODRDY */
    PWR_CR |= (1u << 17);                                       /* over-drive switch */
    while (!(PWR_CSR & (1u << 17))) { }                         /* ODSWRDY */
    FLASH_ACR = 5u | (1u << 8) | (1u << 9) | (1u << 10);        /* 5 wait states, prefetch, I/D cache */
    RCC_CFGR = (0u << 4) | (5u << 10) | (4u << 13);             /* AHB /1, APB1 /4 (45 MHz), APB2 /2 (90 MHz) */
    uint32_t m = src_hse ? 4u : 8u;                             /* VCO input 2 MHz from 8 MHz HSE or 16 MHz HSI */
    RCC_PLLCFGR = m | (180u << 6) | (0u << 16) | (src_hse ? (1u << 22) : 0u) | (8u << 24);   /* N=180, P=/2 -> 180 MHz */
    RCC_CR |= (1u << 24);                                       /* PLLON */
    while (!(RCC_CR & (1u << 25))) { }
    RCC_CFGR = (RCC_CFGR & ~3u) | 2u;                           /* SW = PLL */
    while ((RCC_CFGR & 0xC) != 8u) { }
}

static void uart_init(void)
{
    RCC_AHB1ENR |= 1u;                                          /* GPIOA */
    RCC_APB1ENR |= (1u << 17);                                  /* USART2 */
    GPIOA_MODER = (GPIOA_MODER & ~((3u << 4) | (3u << 6))) | (2u << 4) | (2u << 6);
    GPIOA_AFRL = (GPIOA_AFRL & ~((0xFu << 8) | (0xFu << 12))) | (7u << 8) | (7u << 12);
    USART2_BRR = (45000000u + BAUD / 2) / BAUD;
    USART2_CR1 = (1u << 13) | (1u << 3) | (1u << 2);            /* UE | TE | RE */
}

static void putc_(char c)
{
    while (!(USART2_SR & (1u << 7))) { }                        /* TXE */
    USART2_DR = (uint8_t)c;
}
static void puts_(const char *s) { while (*s) putc_(*s++); }
static void putu64(uint64_t v)
{
    char b[21]; int i = 20; b[i] = 0;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    puts_(&b[i]);
}
/* tiny printf: %s %u %d %lu %llu %c */
static void pf(const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    for (; *fmt; fmt++) {
        if (*fmt != '%') { putc_(*fmt); continue; }
        fmt++;
        if (*fmt == 's') puts_(va_arg(ap, const char *));
        else if (*fmt == 'c') putc_((char)va_arg(ap, int));
        else if (*fmt == 'u') putu64(va_arg(ap, unsigned));
        else if (*fmt == 'd') { int v = va_arg(ap, int); if (v < 0) { putc_('-'); v = -v; } putu64((unsigned)v); }
        else if (*fmt == 'l' && fmt[1] == 'l' && fmt[2] == 'u') { fmt += 2; putu64(va_arg(ap, unsigned long long)); }
        else putc_(*fmt);
    }
    va_end(ap);
}

void HardFault_Handler(void)
{
    pf("\nE,hardfault-or-stack-overflow\n");
    for (;;) { }
}

/* ---------------------------- deterministic RNG --------------------------------------------- */
static uint64_t rs[4] = {0x9E3779B97F4A7C15ULL, 0xBF58476D1CE4E5B9ULL, 0x94D049BB133111EBULL, 0x2545F4914F6CDD1DULL};
static inline uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
static uint64_t rnext(void)
{
    uint64_t r = rotl(rs[1] * 5, 7) * 9, t = rs[1] << 17;
    rs[2] ^= rs[0]; rs[3] ^= rs[1]; rs[1] ^= rs[2]; rs[0] ^= rs[3];
    rs[2] ^= t; rs[3] = rotl(rs[3], 45);
    return r;
}
int randombytes(uint8_t *out, size_t n)
{
    while (n) {
        uint64_t v = rnext();
        size_t c = n < 8 ? n : 8;
        memcpy(out, &v, c);
        out += c; n -= c;
    }
    return 0;
}
static int rng_cb(void *ctx, unsigned char *out, size_t n) { (void)ctx; randombytes(out, n); return 0; }

/* --------------------------------- algorithm table ------------------------------------------ */
typedef struct {
    const char *family, *param;
    bool kem;
    size_t pk, sk, ct, ss, sig;
    int (*kg)(uint8_t *, uint8_t *);
    int (*enc)(uint8_t *, uint8_t *, const uint8_t *);
    int (*dec)(uint8_t *, const uint8_t *, const uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
} alg_t;

#define KEM(FAM, PAR, P) { FAM, PAR, true, P##_CRYPTO_PUBLICKEYBYTES, P##_CRYPTO_SECRETKEYBYTES, \
    P##_CRYPTO_CIPHERTEXTBYTES, P##_CRYPTO_BYTES, 0, P##_crypto_kem_keypair, P##_crypto_kem_enc, \
    P##_crypto_kem_dec, NULL, NULL }
#define SIG(FAM, PAR, P) { FAM, PAR, false, P##_CRYPTO_PUBLICKEYBYTES, P##_CRYPTO_SECRETKEYBYTES, \
    0, 0, P##_CRYPTO_BYTES, P##_crypto_sign_keypair, NULL, NULL, P##_crypto_sign_signature, \
    P##_crypto_sign_verify }

static const alg_t ALGS[] = {
    KEM("ML-KEM", "ML-KEM-768", PQCLEAN_MLKEM768_CLEAN),
    SIG("ML-DSA", "ML-DSA-65", PQCLEAN_MLDSA65_CLEAN),
    SIG("Falcon", "Falcon-512", PQCLEAN_FALCON512_CLEAN),
    SIG("SLH-DSA", "SPHINCS+-SHA2-128f-simple", PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN),
};

/* ------------------------------- static buffers (SRAM) -------------------------------------- */
static uint8_t big_stack[STACK_SIZE] __attribute__((aligned(8), section(".stackbuf")));
static uint8_t b_pk[2048], b_sk[4096], b_ct[17408], b_ss[64], b_ss2[64];
static uint8_t mbed_heap[MBED_HEAP] __attribute__((aligned(8)));
static uint8_t *pk = b_pk, *sk = b_sk, *ct = b_ct, *sig = b_ct, *ss = b_ss, *ss2 = b_ss2;
static size_t siglen;

/* ------------------------------- measurement machinery -------------------------------------- */
static const char *PLC = "sram";
static uint32_t samples[MAX_TRIALS];          /* CPU cycles */
static const char *cur_family, *cur_param;

static size_t __attribute__((noinline)) stack_used(void (*fn)(void))
{
    uintptr_t sp_addr = (uintptr_t)__builtin_frame_address(0);
    uint8_t *sp = (uint8_t *)sp_addr;
    uint8_t *limit = (uint8_t *)(sp_addr - HEADROOM);
    memset(big_stack, PAINT, (size_t)(limit - big_stack));
    fn();
    uint8_t *p = big_stack;
    while (p < limit && *p == PAINT) p++;
    return (size_t)(sp - p);
}

static void timed(const char *op, void (*fn)(void))
{
    size_t stk = stack_used(fn);   /* doubles as warm-up */
    int n = 0;
    uint64_t total = 0;
    while (n < MAX_TRIALS) {
        uint32_t t0 = DWT_CYCCNT;
        fn();
        uint32_t d = DWT_CYCCNT - t0;
        samples[n++] = d;
        total += d;
        if (n >= MIN_TRIALS && total > CAP_CYC) break;
    }
    for (int i = 0; i < n; i++) pf("S,%s,%s,%s,%s,%d,%u\n", PLC, cur_family, cur_param, op, i, samples[i]);
    pf("O,%s,%s,%s,%s,%d,%u\n", PLC, cur_family, cur_param, op, n, (unsigned)stk);
}

static void check(const char *what, bool ok)
{
    pf("C,%s,%s,%s,%s,%s\n", PLC, cur_family, cur_param, what, ok ? "ok" : "FAIL");
}

/* ----------------------------------- PQC operations ----------------------------------------- */
static const alg_t *A;
static void op_kg(void)     { A->kg(pk, sk); }
static void op_enc(void)    { A->enc(ct, ss, pk); }
static void op_dec(void)    { A->dec(ss2, ct, sk); }
static void op_sign(void)   { A->sign(sig, &siglen, MSG, MLEN, sk); }
static void op_verify(void) { if (A->verify(sig, siglen, MSG, MLEN, pk) != 0) pf("E,verify-failed\n"); }

static void run_pqc(const alg_t *a)
{
    A = a; cur_family = a->family; cur_param = a->param;
    if (a->kem) {
        timed("keygen", op_kg);
        a->kg(pk, sk); a->enc(ct, ss, pk);
        timed("encaps", op_enc);
        timed("decaps", op_dec);
        a->enc(ct, ss, pk); a->dec(ss2, ct, sk);
        check("kem-roundtrip", memcmp(ss, ss2, a->ss) == 0);
    } else {
        timed("keygen", op_kg);
        a->kg(pk, sk); a->sign(sig, &siglen, MSG, MLEN, sk);
        timed("sign", op_sign);
        timed("verify", op_verify);
        check("sign-verify", a->verify(sig, siglen, MSG, MLEN, pk) == 0);
        pf("M,%s,%s,%s,sig_bytes,%u\n", PLC, a->family, a->param, (unsigned)siglen);
    }
}

/* ------------------------------ classical operations (mbedTLS) ------------------------------ */
static mbedtls_ecp_group xg;
static mbedtls_mpi xd_a, xd_peer, xz;
static mbedtls_ecp_point xq_a, xq_peer;
static mbedtls_ecdsa_context ec;
static unsigned char c_sig[80], c_hash[32];
static size_t c_siglen;

static void x_setup(void)
{
    mbedtls_ecp_group_init(&xg); mbedtls_mpi_init(&xd_a); mbedtls_mpi_init(&xd_peer); mbedtls_mpi_init(&xz);
    mbedtls_ecp_point_init(&xq_a); mbedtls_ecp_point_init(&xq_peer);
    mbedtls_ecp_group_load(&xg, MBEDTLS_ECP_DP_CURVE25519);
    mbedtls_ecdh_gen_public(&xg, &xd_a, &xq_a, rng_cb, NULL);
    mbedtls_ecdh_gen_public(&xg, &xd_peer, &xq_peer, rng_cb, NULL);
}
static void op_x_keygen(void)
{
    mbedtls_mpi d; mbedtls_ecp_point q; mbedtls_mpi_init(&d); mbedtls_ecp_point_init(&q);
    mbedtls_ecdh_gen_public(&xg, &d, &q, rng_cb, NULL);
    mbedtls_mpi_free(&d); mbedtls_ecp_point_free(&q);
}
static void op_x_encaps(void)
{
    mbedtls_mpi d, z; mbedtls_ecp_point q; mbedtls_mpi_init(&d); mbedtls_mpi_init(&z); mbedtls_ecp_point_init(&q);
    mbedtls_ecdh_gen_public(&xg, &d, &q, rng_cb, NULL);
    mbedtls_ecdh_compute_shared(&xg, &z, &xq_peer, &d, rng_cb, NULL);
    mbedtls_mpi_free(&d); mbedtls_mpi_free(&z); mbedtls_ecp_point_free(&q);
}
static void op_x_decaps(void)
{
    mbedtls_ecdh_compute_shared(&xg, &xz, &xq_peer, &xd_a, rng_cb, NULL);
}
static void op_ec_keygen(void)
{
    mbedtls_ecdsa_context k; mbedtls_ecdsa_init(&k);
    mbedtls_ecdsa_genkey(&k, MBEDTLS_ECP_DP_SECP256R1, rng_cb, NULL);
    mbedtls_ecdsa_free(&k);
}
static void op_ec_sign(void)
{
    mbedtls_sha256(MSG, MLEN, c_hash, 0);
    mbedtls_ecdsa_write_signature(&ec, MBEDTLS_MD_SHA256, c_hash, 32, c_sig, sizeof c_sig, &c_siglen, rng_cb, NULL);
}
static void op_ec_verify(void)
{
    mbedtls_sha256(MSG, MLEN, c_hash, 0);
    if (mbedtls_ecdsa_read_signature(&ec, c_hash, 32, c_sig, c_siglen) != 0) pf("E,ecdsa-verify-failed\n");
}

static void run_classical(void)
{
    cur_family = "ECDH"; cur_param = "X25519";
    x_setup();
    timed("keygen", op_x_keygen);
    timed("encaps", op_x_encaps);
    timed("decaps", op_x_decaps);
    {
        mbedtls_mpi z1, z2; mbedtls_mpi_init(&z1); mbedtls_mpi_init(&z2);
        mbedtls_ecdh_compute_shared(&xg, &z1, &xq_peer, &xd_a, rng_cb, NULL);
        mbedtls_ecdh_compute_shared(&xg, &z2, &xq_a, &xd_peer, rng_cb, NULL);
        check("ecdh-agree", mbedtls_mpi_cmp_mpi(&z1, &z2) == 0);
        mbedtls_mpi_free(&z1); mbedtls_mpi_free(&z2);
    }
    cur_family = "ECDSA"; cur_param = "ECDSA-P256";
    mbedtls_ecdsa_init(&ec);
    mbedtls_ecdsa_genkey(&ec, MBEDTLS_ECP_DP_SECP256R1, rng_cb, NULL);
    timed("keygen", op_ec_keygen);
    op_ec_sign();
    timed("sign", op_ec_sign);
    timed("verify", op_ec_verify);
    check("ecdsa-sign-verify", mbedtls_ecdsa_read_signature(&ec, c_hash, 32, c_sig, c_siglen) == 0);
    pf("M,%s,ECDSA,ECDSA-P256,sig_bytes,%u\n", PLC, (unsigned)c_siglen);
}

#ifdef LOOP_MODE
/* Energy mode (cmake -DLOOP_MODE=ON): "RUN <op> <seconds>" over the ST-Link serial port. Prints #LOOP_ARM, waits 15 s
 * in WFI sleep (zero the meter), prints #LOOP_START, repeats one operation back to back, prints
 * #LOOP_END,<op>,<n>,<elapsed_us>. Elapsed time is the sum of the measured per-operation cycle counts.
 * ops: spin kem_enc kem_dec dsa_sign dsa_verify fal_sign fal_verify slh_sign x_derive ecdsa_sign ecdsa_verify */
#define SYST_CSR REG(0xE000E010)
#define SYST_RVR REG(0xE000E014)
#define SYST_CVR REG(0xE000E018)
static volatile uint32_t ticks_ms;
void SysTick_Handler(void) { ticks_ms++; }

static void op_spin(void) { for (volatile uint32_t i = 0; i < 20000; i++) { } }
static void prep_pqc(const alg_t *a)
{
    A = a; a->kg(pk, sk);
    if (a->kem) a->enc(ct, ss, pk); else a->sign(sig, &siglen, MSG, MLEN, sk);
}
static void sleep_ms_wfi(uint32_t ms)
{
    ticks_ms = 0; SYST_RVR = CPU_HZ / 1000 - 1; SYST_CVR = 0; SYST_CSR = 7u;     /* core clock, interrupt, enable */
    while (ticks_ms < ms) __asm volatile ("wfi");
    SYST_CSR = 0;
}
static int getc_timeout(void)                    /* -1 on timeout (about 1 s) */
{
    uint32_t t0 = DWT_CYCCNT;
    while (DWT_CYCCNT - t0 < CPU_HZ) {
        if (USART2_SR & (1u << 5)) return (int)(USART2_DR & 0xFF);                 /* RXNE */
        if (USART2_SR & (1u << 3)) (void)USART2_DR;                                /* ORE: clear */
    }
    return -1;
}
static int parse_run(const char *line, char *op, int *secs)
{
    if (strncmp(line, "RUN ", 4)) return 0;
    const char *p = line + 4; int i = 0;
    while (*p && *p != ' ' && i < 23) op[i++] = *p++;
    op[i] = 0;
    while (*p == ' ') p++;
    int v = 0, any = 0;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (*p++ - '0'); any = 1; }
    *secs = v;
    return i > 0 && any && v > 0;
}
static void loop_command(const char *op, int secs)
{
    void (*fn)(void) = NULL;
    if (!strcmp(op, "spin")) fn = op_spin;
    else if (!strcmp(op, "kem_enc"))    { prep_pqc(&ALGS[0]); fn = op_enc; }
    else if (!strcmp(op, "kem_dec"))    { prep_pqc(&ALGS[0]); fn = op_dec; }
    else if (!strcmp(op, "dsa_sign"))   { prep_pqc(&ALGS[1]); fn = op_sign; }
    else if (!strcmp(op, "dsa_verify")) { prep_pqc(&ALGS[1]); fn = op_verify; }
    else if (!strcmp(op, "fal_sign"))   { prep_pqc(&ALGS[2]); fn = op_sign; }
    else if (!strcmp(op, "fal_verify")) { prep_pqc(&ALGS[2]); fn = op_verify; }
    else if (!strcmp(op, "slh_sign"))   { prep_pqc(&ALGS[3]); fn = op_sign; }
    else if (!strcmp(op, "x_derive"))   { x_setup(); fn = op_x_decaps; }
    else if (!strcmp(op, "ecdsa_sign") || !strcmp(op, "ecdsa_verify")) {
        mbedtls_ecdsa_init(&ec); mbedtls_ecdsa_genkey(&ec, MBEDTLS_ECP_DP_SECP256R1, rng_cb, NULL);
        op_ec_sign(); fn = !strcmp(op, "ecdsa_sign") ? op_ec_sign : op_ec_verify;
    }
    if (!fn) { pf("E,unknown-op,%s\n", op); return; }
    fn();
    pf("#LOOP_ARM,%s,%d\n", op, secs);
    sleep_ms_wfi(15000);
    pf("#LOOP_START\n");
    uint32_t n = 0; uint64_t total = 0, target = (uint64_t)secs * CPU_HZ;
    while (total < target) {
        uint32_t t0 = DWT_CYCCNT;
        fn();
        total += (uint32_t)(DWT_CYCCNT - t0);
        n++;
    }
    pf("#LOOP_END,%s,%u,%llu\n", op, n, (unsigned long long)(total / (CPU_HZ / 1000000u)));
}
static void loop_main(void)
{
    char line[48]; int len; char op[24]; int secs;
    for (;;) {
        pf("#READY\n");
        len = 0;
        for (;;) {
            int c = getc_timeout();
            if (c < 0) { if (len == 0) pf("#READY\n"); continue; }
            if (c == '\r') continue;
            if (c == '\n') break;
            if (len < (int)sizeof line - 1) line[len++] = (char)c;
        }
        line[len] = 0;
        if (parse_run(line, op, &secs)) loop_command(op, secs);
        else pf("E,bad-command,%s\n", line);
    }
}
#endif

/* ------------------------------------- main ------------------------------------------------- */
void __attribute__((noreturn, used, noinline)) bench_main(void)
{
    pf("\n#META,chip,STM32F446RE-Nucleo\n#META,clock_src,%s\n#META,cpu_hz,%u\n", clock_src, CPU_HZ);
    pf("#META,msg_len,%u\n#META,stack_size,%u\n#META,placement,%s\n", (unsigned)MLEN, (unsigned)STACK_SIZE, PLC);
    mbedtls_memory_buffer_alloc_init(mbed_heap, sizeof mbed_heap);
#ifdef LOOP_MODE
    loop_main();
#endif
#ifndef ONLY_CLASSICAL
    for (size_t i = 0; i < sizeof ALGS / sizeof ALGS[0]; i++) run_pqc(&ALGS[i]);
#endif
    run_classical();
    pf("#DONE\n");
    for (;;) { }
}

int main(void)
{
    clock_init();
    uart_init();
    DEMCR |= (1u << 24);                 /* TRCENA */
    DWT_CYCCNT = 0;
    DWT_CTRL |= 1u;                      /* CYCCNTENA */
    /* give the host time to open the virtual COM port, then run on the big static stack */
    for (volatile uint32_t i = 0; i < 60000000u; i++) { }
    uint32_t top = (uint32_t)(big_stack + STACK_SIZE);
    __asm volatile ("mov sp, %0\n\t"
                    "bl bench_main\n\t" :: "r"(top) : "memory");
    for (;;) { }
}
