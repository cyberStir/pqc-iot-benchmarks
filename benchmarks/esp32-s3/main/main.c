/*
 * PQC + classical micro-benchmark for ESP32-S3 (N16R8), first pass.
 *
 * PQC:       PQClean "clean" portable C  (ML-KEM-768, ML-DSA-65, Falcon-512, SPHINCS+-SHA2-128f-simple)
 * Classical: mbedTLS PSA API bundled with ESP-IDF  (X25519, ECDSA P-256)
 *
 * Every operation is run in a FreeRTOS task pinned to core 1 whose stack lives either in internal
 * SRAM or in external PSRAM ("placement"); key/ciphertext/signature buffers go to the same memory.
 * Timing is the CPU cycle counter (CCOUNT, 240 MHz). Randomness for PQClean comes from a seeded
 * xoshiro256** so the TRNG cost is not part of the timings.
 *
 * Output (UART, 921600 baud, CSV lines):
 *   #META,key,value
 *   C,placement,family,param,check,result
 *   S,placement,family,param,operation,index,cycles       (one line per timed sample)
 *   O,placement,family,param,operation,n_trials,stack_bytes (summary per operation)
 *   #DONE
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_cpu.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_clk_tree.h"
#include "esp_system.h"
#include "esp_idf_version.h"
#include "soc/clk_tree_defs.h"
#include "psa/crypto.h"

#include "randombytes.h"
#include <ml-kem-768/clean/api.h>
#include <ml-dsa-65/clean/api.h>
#include <falcon-512/clean/api.h>
#include <sphincs-sha2-128f-simple/clean/api.h>

/* ------------------------------------------------------------------------------------------ */
/* Same protocol as the Pi benchmarks (benchmarks/pi-linux): up to 1000 trials, stop after 60 s once 10 are done.
 * The first measurement pass used 200 / 5 / 20 s. */
#define MAX_TRIALS 1000
#define MIN_TRIALS 10
#define CAP_US     60000000LL
#define STACK_SIZE (160 * 1024)
#define PAINT      0xA5
#define HEADROOM   512

/* same 130-byte message as the Pi benchmarks */
#define MSG_STR "PQC IoT benchmark test message - fixed length payload for signing" \
                "PQC IoT benchmark test message - fixed length payload for signing"
static const uint8_t MSG[] = MSG_STR;
#define MLEN (sizeof(MSG) - 1)

/* ---------------------------- deterministic RNG for PQClean ------------------------------- */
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

/* --------------------------------- algorithm table ---------------------------------------- */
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

static const alg_t ALGS[] __attribute__((unused)) = {
    KEM("ML-KEM", "ML-KEM-768", PQCLEAN_MLKEM768_CLEAN),
    SIG("ML-DSA", "ML-DSA-65", PQCLEAN_MLDSA65_CLEAN),
    SIG("Falcon", "Falcon-512", PQCLEAN_FALCON512_CLEAN),
    SIG("SLH-DSA", "SPHINCS+-SHA2-128f-simple", PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN),
};

/* ------------------------------- measurement machinery ------------------------------------ */
static const char *plc_name;
static uint8_t *stk_base;
static uint32_t samples[MAX_TRIALS];
static const char *cur_family, *cur_param;

static size_t __attribute__((noinline)) stack_used(void (*fn)(void))
{
    uintptr_t sp_addr = (uintptr_t)__builtin_frame_address(0);
    uint8_t *sp = (uint8_t *)sp_addr;
    uint8_t *limit = (uint8_t *)(sp_addr - HEADROOM);
    memset(stk_base, PAINT, (size_t)(limit - stk_base));
    fn();
    uint8_t *p = stk_base;
    while (p < limit && *p == PAINT) p++;
    return (size_t)(sp - p);
}

static void timed(const char *op, void (*fn)(void))
{
    size_t stk = stack_used(fn); /* doubles as the warm-up run */
    int n = 0;
    int64_t t_start = esp_timer_get_time();
    while (n < MAX_TRIALS) {
        uint32_t t0 = esp_cpu_get_cycle_count();
        fn();
        uint32_t t1 = esp_cpu_get_cycle_count();
        samples[n++] = t1 - t0;
        if (n >= MIN_TRIALS && esp_timer_get_time() - t_start > CAP_US) break;
    }
    for (int i = 0; i < n; i++)
        printf("S,%s,%s,%s,%s,%d,%u\n", plc_name, cur_family, cur_param, op, i, (unsigned)samples[i]);
    printf("O,%s,%s,%s,%s,%d,%u\n", plc_name, cur_family, cur_param, op, n, (unsigned)stk);
}

static void check(const char *what, bool ok)
{
    printf("C,%s,%s,%s,%s,%s\n", plc_name, cur_family, cur_param, what, ok ? "ok" : "FAIL");
}

/* ----------------------------------- PQC operations --------------------------------------- */
static const alg_t *A;
static uint8_t *pk, *sk, *ct, *ss, *ss2, *sig;
static size_t siglen;

static void op_kg(void)     { A->kg(pk, sk); }
static void op_enc(void)    { A->enc(ct, ss, pk); }
static void op_dec(void)    { A->dec(ss2, ct, sk); }
static void op_sign(void)   { A->sign(sig, &siglen, MSG, MLEN, sk); }
static void op_verify(void) { if (A->verify(sig, siglen, MSG, MLEN, pk) != 0) printf("E,verify-failed\n"); }

static void run_pqc(const alg_t *a, uint32_t caps)
{
    A = a; cur_family = a->family; cur_param = a->param;
    size_t big = a->sig ? a->sig : a->ct;
    pk = heap_caps_malloc(a->pk, caps); sk = heap_caps_malloc(a->sk, caps);
    ct = heap_caps_malloc(big, caps);   ss = heap_caps_malloc(64, caps);
    ss2 = heap_caps_malloc(64, caps);   sig = ct;
    if (!pk || !sk || !ct || !ss || !ss2) { printf("E,alloc-failed,%s\n", a->param); return; }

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
        printf("M,%s,%s,%s,sig_bytes,%u\n", plc_name, a->family, a->param, (unsigned)siglen);
    }
    heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(ct); heap_caps_free(ss); heap_caps_free(ss2);
}

/* ------------------------------ classical operations (PSA) -------------------------------- */
static psa_key_id_t k_a, k_peer, k_ec;
static uint8_t peer_pub[65], d_out[64], c_sig[80];
static size_t peer_pub_len, c_siglen;

static psa_key_attributes_t attr_x25519(void)
{
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&at, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&at, 255);
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&at, PSA_ALG_ECDH);
    return at;
}
static psa_key_attributes_t attr_p256(void)
{
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&at, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&at, 256);
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&at, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    return at;
}

/* mbedTLS PSA only draws the private scalar at generate time; the public key is computed on export.
 * A real keygen (as in OpenSSL on the Pis) includes the public-key computation, so export it here. */
static void op_x_keygen(void)
{
    psa_key_attributes_t at = attr_x25519(); psa_key_id_t k; uint8_t pub[65]; size_t pl;
    psa_generate_key(&at, &k); psa_export_public_key(k, pub, sizeof pub, &pl); psa_destroy_key(k);
}
static void op_x_encaps(void) /* ephemeral keygen (incl. public key) + derive, like the Pi classical.py */
{
    psa_key_attributes_t at = attr_x25519(); psa_key_id_t k; size_t l, pl; uint8_t pub[65];
    psa_generate_key(&at, &k);
    psa_export_public_key(k, pub, sizeof pub, &pl);
    psa_raw_key_agreement(PSA_ALG_ECDH, k, peer_pub, peer_pub_len, d_out, sizeof d_out, &l);
    psa_destroy_key(k);
}
static void op_x_decaps(void)
{
    size_t l;
    psa_raw_key_agreement(PSA_ALG_ECDH, k_a, peer_pub, peer_pub_len, d_out, sizeof d_out, &l);
}
static void op_ec_keygen(void)
{
    psa_key_attributes_t at = attr_p256(); psa_key_id_t k; uint8_t pub[65]; size_t pl;
    psa_generate_key(&at, &k); psa_export_public_key(k, pub, sizeof pub, &pl); psa_destroy_key(k);
}
static void op_ec_sign(void)
{
    psa_sign_message(k_ec, PSA_ALG_ECDSA(PSA_ALG_SHA_256), MSG, MLEN, c_sig, sizeof c_sig, &c_siglen);
}
static void op_ec_verify(void)
{
    if (psa_verify_message(k_ec, PSA_ALG_ECDSA(PSA_ALG_SHA_256), MSG, MLEN, c_sig, c_siglen) != PSA_SUCCESS)
        printf("E,ecdsa-verify-failed\n");
}

static void run_classical(void)
{
    psa_key_attributes_t at;
    cur_family = "ECDH"; cur_param = "X25519";
    at = attr_x25519();
    psa_generate_key(&at, &k_a); psa_generate_key(&at, &k_peer);
    psa_export_public_key(k_peer, peer_pub, sizeof peer_pub, &peer_pub_len);
    timed("keygen", op_x_keygen);
    timed("encaps", op_x_encaps);
    timed("decaps", op_x_decaps);
    {   /* both sides derive the same secret */
        uint8_t pa[65], s1[32], s2[32]; size_t la, l1, l2;
        psa_export_public_key(k_a, pa, sizeof pa, &la);
        psa_raw_key_agreement(PSA_ALG_ECDH, k_a, peer_pub, peer_pub_len, s1, sizeof s1, &l1);
        psa_raw_key_agreement(PSA_ALG_ECDH, k_peer, pa, la, s2, sizeof s2, &l2);
        check("ecdh-agree", l1 == l2 && memcmp(s1, s2, l1) == 0);
    }
    psa_destroy_key(k_a); psa_destroy_key(k_peer);

    cur_family = "ECDSA"; cur_param = "ECDSA-P256";
    at = attr_p256();
    psa_generate_key(&at, &k_ec);
    timed("keygen", op_ec_keygen);
    op_ec_sign();
    timed("sign", op_ec_sign);
    timed("verify", op_ec_verify);
    check("ecdsa-sign-verify", psa_verify_message(k_ec, PSA_ALG_ECDSA(PSA_ALG_SHA_256), MSG, MLEN, c_sig, c_siglen) == PSA_SUCCESS);
    printf("M,%s,ECDSA,ECDSA-P256,sig_bytes,%u\n", plc_name, (unsigned)c_siglen);
    psa_destroy_key(k_ec);
}

/* ------------------------------------- task / main ---------------------------------------- */
static volatile bool task_done;
static uint32_t task_caps;

#ifdef LOOP_MODE
/*
 * Energy-measurement mode (idf.py -DLOOP_MODE=ON build). Waits for a line on the UART:
 *     RUN <op> <seconds>
 * then prints #LOOP_ARM, waits 15 s (zero the USB meter now), prints #LOOP_START, repeats one
 * operation back to back for <seconds>, and prints #LOOP_END,<op>,<n_ops>,<elapsed_us>.
 * Energy per op = mAh/1000 * V * 3600 / n_ops  (read the meter at #LOOP_END).
 * ops: spin kem_enc kem_dec dsa_sign dsa_verify fal_sign fal_verify slh_sign x_derive ecdsa_sign ecdsa_verify
 */
#include "driver/uart.h"
static char loop_op[24];
static int loop_secs;

static void op_spin(void) { for (volatile uint32_t i = 0; i < 20000; i++) { } }

static void prep_pqc(const alg_t *a, uint32_t caps)
{
    A = a;
    size_t big = a->sig ? a->sig : a->ct;
    pk = heap_caps_malloc(a->pk, caps); sk = heap_caps_malloc(a->sk, caps);
    ct = heap_caps_malloc(big, caps);   ss = heap_caps_malloc(64, caps);
    ss2 = heap_caps_malloc(64, caps);   sig = ct;
    a->kg(pk, sk);
    if (a->kem) a->enc(ct, ss, pk); else a->sign(sig, &siglen, MSG, MLEN, sk);
}

static void loop_body(void)
{
    void (*fn)(void) = NULL;
    if (!strcmp(loop_op, "spin")) fn = op_spin;
    else if (!strcmp(loop_op, "kem_enc"))    { prep_pqc(&ALGS[0], task_caps); fn = op_enc; }
    else if (!strcmp(loop_op, "kem_dec"))    { prep_pqc(&ALGS[0], task_caps); fn = op_dec; }
    else if (!strcmp(loop_op, "dsa_sign"))   { prep_pqc(&ALGS[1], task_caps); fn = op_sign; }
    else if (!strcmp(loop_op, "dsa_verify")) { prep_pqc(&ALGS[1], task_caps); fn = op_verify; }
    else if (!strcmp(loop_op, "fal_sign"))   { prep_pqc(&ALGS[2], task_caps); fn = op_sign; }
    else if (!strcmp(loop_op, "fal_verify")) { prep_pqc(&ALGS[2], task_caps); fn = op_verify; }
    else if (!strcmp(loop_op, "slh_sign"))   { prep_pqc(&ALGS[3], task_caps); fn = op_sign; }
    else if (!strcmp(loop_op, "x_derive")) {
        psa_key_attributes_t at = attr_x25519();
        psa_generate_key(&at, &k_a); psa_generate_key(&at, &k_peer);
        psa_export_public_key(k_peer, peer_pub, sizeof peer_pub, &peer_pub_len);
        fn = op_x_decaps;
    } else if (!strcmp(loop_op, "ecdsa_sign") || !strcmp(loop_op, "ecdsa_verify")) {
        psa_key_attributes_t at = attr_p256();
        psa_generate_key(&at, &k_ec);
        op_ec_sign();
        fn = !strcmp(loop_op, "ecdsa_sign") ? op_ec_sign : op_ec_verify;
    }
    if (!fn) { printf("E,unknown-op,%s\n", loop_op); return; }

    fn(); /* warm-up */
    printf("#LOOP_ARM,%s,%d\n", loop_op, loop_secs);
    vTaskDelay(pdMS_TO_TICKS(15000));
    printf("#LOOP_START\n");
    uint32_t n = 0;
    int64_t t0 = esp_timer_get_time(), t1;
    do { fn(); n++; t1 = esp_timer_get_time(); } while (t1 - t0 < (int64_t)loop_secs * 1000000LL);
    printf("#LOOP_END,%s,%u,%lld\n", loop_op, (unsigned)n, (long long)(t1 - t0));
}
#endif

static void bench_task(void *arg)
{
#ifdef LOOP_MODE
    loop_body();
    task_done = true;
    vTaskDelay(portMAX_DELAY);
#endif
#ifndef ONLY_CLASSICAL
    for (size_t i = 0; i < sizeof ALGS / sizeof ALGS[0]; i++) run_pqc(&ALGS[i], task_caps);
#endif
    run_classical();
    task_done = true;
    vTaskDelay(portMAX_DELAY);
}

static void run_placement(const char *name, uint32_t caps)
{
    plc_name = name; task_caps = caps; task_done = false;
    stk_base = heap_caps_aligned_alloc(16, STACK_SIZE, caps | MALLOC_CAP_8BIT);
    StaticTask_t *tcb = heap_caps_malloc(sizeof(StaticTask_t), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!stk_base || !tcb) { printf("E,stack-alloc-failed,%s\n", name); return; }
    printf("#META,placement,%s\n", name);
    TaskHandle_t h = xTaskCreateStaticPinnedToCore(bench_task, "bench", STACK_SIZE, NULL, configMAX_PRIORITIES - 2, stk_base, tcb, 1);
    while (!task_done) vTaskDelay(pdMS_TO_TICKS(200));
    vTaskDelay(pdMS_TO_TICKS(500));
#ifdef LOOP_MODE
    vTaskDelete(h);
    vTaskDelay(pdMS_TO_TICKS(200));
    heap_caps_free(stk_base); heap_caps_free(tcb);
#else
    (void)h;
#endif
}

#ifdef LOOP_MODE
static void loop_main(void)
{
    uart_driver_install(UART_NUM_0, 512, 0, 0, NULL, 0);
    char line[64]; int len = 0;
    for (;;) {
        printf("#READY\n");
        len = 0;
        for (;;) {
            uint8_t c;
            if (uart_read_bytes(UART_NUM_0, &c, 1, pdMS_TO_TICKS(1000)) != 1) { if (len == 0) { printf("#READY\n"); } continue; }
            if (c == '\r') continue;
            if (c == '\n') break;
            if (len < (int)sizeof line - 1) line[len++] = (char)c;
        }
        line[len] = 0;
        if (sscanf(line, "RUN %23s %d", loop_op, &loop_secs) == 2 && loop_secs > 0) {
            run_placement("internal", MALLOC_CAP_INTERNAL);
        } else {
            printf("E,bad-command,%s\n", line);
        }
    }
}
#endif

void app_main(void)
{
    uint32_t hz = 0;
    esp_clk_tree_src_get_freq_hz(SOC_MOD_CLK_CPU, ESP_CLK_TREE_SRC_FREQ_PRECISION_CACHED, &hz);
    vTaskDelay(pdMS_TO_TICKS(1500));
    printf("\n#META,chip,ESP32-S3-N16R8\n#META,idf,%s\n#META,cpu_hz,%u\n", esp_get_idf_version(), (unsigned)hz);
    printf("#META,free_internal,%u\n#META,free_psram,%u\n",
           (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    printf("#META,msg_len,%u\n#META,stack_size,%u\n", (unsigned)MLEN, (unsigned)STACK_SIZE);
    if (psa_crypto_init() != PSA_SUCCESS) printf("E,psa-init-failed\n");

#ifdef LOOP_MODE
    loop_main();
#endif
    run_placement("internal", MALLOC_CAP_INTERNAL);
    run_placement("psram", MALLOC_CAP_SPIRAM);
    printf("#DONE\n");
    vTaskDelay(portMAX_DELAY);
}
