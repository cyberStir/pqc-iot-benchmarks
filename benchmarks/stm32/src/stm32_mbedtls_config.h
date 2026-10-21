/* Minimal mbedTLS 3.6 configuration for the STM32 benchmark: X25519 (ECDH) and ECDSA P-256 only,
 * static memory arena, no entropy source, no TLS, no PSA. Randomness comes from the benchmark's RNG callback. */
#ifndef STM32_MBEDTLS_CONFIG_H
#define STM32_MBEDTLS_CONFIG_H

#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C

#define MBEDTLS_HAVE_ASM

#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_MD_C
#define MBEDTLS_OID_C

#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
/* Fixed-point comb tables, as in the Pico build (benchmarks/pico/src/mbedtls_config.h), so the classical results are
 * comparable. The first full STM32 run had this at 0 to save heap; its classical rows are superseded. */
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 1

#endif /* STM32_MBEDTLS_CONFIG_H */

