/*
 * PQC + classical micro-benchmark for the Raspberry Pi Pico WH (RP2040, Cortex-M0+), first pass.
 * Same operations, message, statistics protocol and CSV format as benchmarks/esp32-s3/main/main.c.
 *
 * PQC:       PQClean "clean" portable C (ML-KEM-768, ML-DSA-65, Falcon-512, SPHINCS+-SHA2-128f-simple)
 * Classical: mbedTLS 3.6 from pico-sdk (X25519, ECDSA P-256), generic C bignum, no hardware acceleration
 *
 * The benchmark runs on a 128 KiB static stack (the SDK stack is only a few KiB). Code executes from
 * flash through the XIP cache, data/stack/buffers live in SRAM. Timing is the RP2040's 1 MHz timer.
 * Randomness for PQClean comes from a seeded xoshiro256** so no entropy source is part of the timings.
 *
 * Output over USB CDC (CSV lines): #META, C (self test), S (sample, microseconds), O (summary: n, stack),
 * M (signature size), E (error), #DONE.   Build with -DLOOP_MODE=ON for the energy loops (see below).
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "pico/stdlib.h"
#include "pico/time.h"
#include "hardware/clocks.h"

#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"

#include "randombytes.h"
#include <ml-kem-768/clean/api.h>
#include <ml-dsa-65/clean/api.h>
#include <falcon-512/clean/api.h>
#include <sphincs-sha2-128f-simple/clean/api.h>

#define SYS_KHZ    133000
/* Same protocol as the Pi benchmarks: up to 1000 trials, stop after 60 s once 10 are done (first pass: 200 / 5 / 20 s). */
#define MAX_TRIALS 1000
#define MIN_TRIALS 10
#define CAP_US     60000000LL
#define STACK_SIZE (128 * 1024)
#define PAINT      0xA5
#define HEADROOM   256

#define MSG_STR "PQC IoT benchmark test message - fixed length payload for signing" \
                "PQC IoT benchmark test message - fixed length payload for signing"
static const uint8_t MSG[] = MSG_STR;
#define MLEN (sizeof(MSG) - 1)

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
        memcpy(out, &v, c);   /* byte-wise safe: out may be unaligned, memcpy handles it */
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
static uint8_t big_stack[STACK_SIZE] __attribute__((aligned(8)));
static uint8_t b_pk[2048], b_sk[4096], b_ct[17408], b_ss[64], b_ss2[64];
static uint8_t *pk = b_pk, *sk = b_sk, *ct = b_ct, *sig = b_ct, *ss = b_ss, *ss2 = b_ss2;
static size_t siglen;

/* ------------------------------- measurement machinery -------------------------------------- */
static const char *PLC = "sram";
static uint32_t samples[MAX_TRIALS];          /* microseconds */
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
    uint64_t t_start = time_us_64();
    while (n < MAX_TRIALS) {
        uint64_t t0 = time_us_64();
        fn();
        uint64_t t1 = time_us_64();
        samples[n++] = (uint32_t)(t1 - t0);
        if (n >= MIN_TRIALS && (int64_t)(time_us_64() - t_start) > CAP_US) break;
    }
    for (int i = 0; i < n; i++)
        printf("S,%s,%s,%s,%s,%d,%u\n", PLC, cur_family, cur_param, op, i, (unsigned)samples[i]);
    printf("O,%s,%s,%s,%s,%d,%u\n", PLC, cur_family, cur_param, op, n, (unsigned)stk);
}

static void check(const char *what, bool ok)
{
    printf("C,%s,%s,%s,%s,%s\n", PLC, cur_family, cur_param, what, ok ? "ok" : "FAIL");
}

/* ----------------------------------- PQC operations ----------------------------------------- */
static const alg_t *A;
static void op_kg(void)     { A->kg(pk, sk); }
static void op_enc(void)    { A->enc(ct, ss, pk); }
static void op_dec(void)    { A->dec(ss2, ct, sk); }
static void op_sign(void)   { A->sign(sig, &siglen, MSG, MLEN, sk); }
static void op_verify(void) { if (A->verify(sig, siglen, MSG, MLEN, pk) != 0) printf("E,verify-failed\n"); }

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
        printf("M,%s,%s,%s,sig_bytes,%u\n", PLC, a->family, a->param, (unsigned)siglen);
    }
}

/* ------------------------------ classical operations (mbedTLS) ------------------------------ */
static mbedtls_ecp_group xg;                         /* Curve25519 group */
static mbedtls_mpi xd_a, xd_peer, xz;                /* private keys, shared secret */
static mbedtls_ecp_point xq_a, xq_peer;              /* public keys */
static mbedtls_ecdsa_context ec;                     /* P-256 key pair */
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
static void op_x_encaps(void)      /* ephemeral keygen (incl. public key) + derive, like the Pi classical.py */
{
    mbedtls_mpi d, z; mbedtls_ecp_point q; mbedtls_mpi_init(&d); mbedtls_mpi_init(&z); mbedtls_ecp_point_init(&q);
    mbedtls_ecdh_gen_public(&xg, &d, &q, rng_cb, NULL);
    mbedtls_ecdh_compute_shared(&xg, &z, &xq_peer, &d, rng_cb, NULL);
    mbedtls_mpi_free(&d); mbedtls_mpi_free(&z); mbedtls_ecp_point_free(&q);
}
static void op_x_decaps(void)      /* derive only */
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
    if (mbedtls_ecdsa_read_signature(&ec, c_hash, 32, c_sig, c_siglen) != 0) printf("E,ecdsa-verify-failed\n");
}

static void run_classical(void)
{
    cur_family = "ECDH"; cur_param = "X25519";
    x_setup();
    timed("keygen", op_x_keygen);
    timed("encaps", op_x_encaps);
    timed("decaps", op_x_decaps);
    {   /* both sides derive the same secret */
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
    printf("M,%s,ECDSA,ECDSA-P256,sig_bytes,%u\n", PLC, (unsigned)c_siglen);
}

#ifdef LOOP_MODE
/* Energy mode: "RUN <op> <seconds>" over USB CDC; prints #LOOP_ARM, waits 15 s (zero the meter), #LOOP_START,
 * loops one operation, prints #LOOP_END,<op>,<n>,<elapsed_us>.
 * ops: spin kem_enc kem_dec dsa_sign dsa_verify fal_sign fal_verify slh_sign x_derive ecdsa_sign ecdsa_verify */
static void op_spin(void) { for (volatile uint32_t i = 0; i < 20000; i++) { } }
static void prep_pqc(const alg_t *a)
{
    A = a; a->kg(pk, sk);
    if (a->kem) a->enc(ct, ss, pk); else a->sign(sig, &siglen, MSG, MLEN, sk);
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
    if (!fn) { printf("E,unknown-op,%s\n", op); return; }
    fn();
    printf("#LOOP_ARM,%s,%d\n", op, secs);
    sleep_ms(15000);
    printf("#LOOP_START\n");
    uint32_t n = 0; uint64_t t0 = time_us_64(), t1;
    do { fn(); n++; t1 = time_us_64(); } while ((int64_t)(t1 - t0) < (int64_t)secs * 1000000LL);
    printf("#LOOP_END,%s,%u,%lld\n", op, (unsigned)n, (long long)(t1 - t0));
}
static void loop_main(void)
{
    char line[64]; int len;
    for (;;) {
        printf("#READY\n");
        len = 0;
        for (;;) {
            int c = getchar_timeout_us(1000000);
            if (c == PICO_ERROR_TIMEOUT) { if (len == 0) printf("#READY\n"); continue; }
            if (c == '\r') continue;
            if (c == '\n') break;
            if (len < (int)sizeof line - 1) line[len++] = (char)c;
        }
        line[len] = 0;
        char op[24]; int secs;
        if (sscanf(line, "RUN %23s %d", op, &secs) == 2 && secs > 0) loop_command(op, secs);
        else printf("E,bad-command,%s\n", line);
    }
}
#endif

/* ------------------------------------- main ------------------------------------------------- */
void __attribute__((noreturn, used, noinline)) bench_main(void)
{
    printf("\n#META,chip,RP2040-Pico-WH\n#META,sdk,%s\n#META,cpu_hz,%u\n", PICO_SDK_VERSION_STRING,
           (unsigned)clock_get_hz(clk_sys));
    printf("#META,msg_len,%u\n#META,stack_size,%u\n#META,placement,%s\n", (unsigned)MLEN, (unsigned)STACK_SIZE, PLC);
#ifdef LOOP_MODE
    loop_main();
#endif
#ifndef ONLY_CLASSICAL
    for (size_t i = 0; i < sizeof ALGS / sizeof ALGS[0]; i++) run_pqc(&ALGS[i]);
#endif
    run_classical();
    printf("#DONE\n");
    for (;;) sleep_ms(1000);
}

int main(void)
{
    set_sys_clock_khz(SYS_KHZ, true);
    stdio_init_all();
    while (!stdio_usb_connected()) sleep_ms(100);   /* wait for the host to open the port */
    sleep_ms(2000);
    uint32_t top = (uint32_t)(big_stack + STACK_SIZE);
    __asm volatile ("mov sp, %0\n\t"
                    "bl bench_main\n\t" :: "r"(top) : "memory");
    for (;;) { }
}
