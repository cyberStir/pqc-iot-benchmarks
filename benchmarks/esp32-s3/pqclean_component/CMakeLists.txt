# PQClean (portable "clean" C reference code) wrapped as an ESP-IDF component.
# The clone lives in benchmarks/third_party/PQClean and is shared by all MCU projects.
set(PQC ${CMAKE_CURRENT_LIST_DIR}/../../third_party/PQClean)

set(ALG_DIRS
    ${PQC}/crypto_kem/ml-kem-768/clean
    ${PQC}/crypto_sign/ml-dsa-65/clean
    ${PQC}/crypto_sign/falcon-512/clean
    ${PQC}/crypto_sign/sphincs-sha2-128f-simple/clean
)

set(SRCS ${PQC}/common/fips202.c ${PQC}/common/sha2.c)
foreach(d ${ALG_DIRS})
    file(GLOB s ${d}/*.c)
    list(APPEND SRCS ${s})
endforeach()

idf_component_register(SRCS ${SRCS}
                       INCLUDE_DIRS ${PQC}/common ${PQC}/crypto_kem ${PQC}/crypto_sign)

# PQClean is third-party C; silence warnings that are not ours to fix.
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error -w -O2)
