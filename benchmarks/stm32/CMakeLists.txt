cmake_minimum_required(VERSION 3.20)
set(CMAKE_TOOLCHAIN_FILE ${CMAKE_CURRENT_LIST_DIR}/toolchain.cmake)
project(pqc_bench_stm32 C ASM)
set(CMAKE_C_STANDARD 11)

set(PQC ${CMAKE_CURRENT_LIST_DIR}/../third_party/PQClean)
set(MBED ${CMAKE_CURRENT_LIST_DIR}/../third_party/pico-sdk/lib/mbedtls)   # mbedTLS 3.6 source reused from the Pico SDK

set(ALG_DIRS
    ${PQC}/crypto_kem/ml-kem-768/clean
    ${PQC}/crypto_sign/ml-dsa-65/clean
    ${PQC}/crypto_sign/falcon-512/clean
    ${PQC}/crypto_sign/sphincs-sha2-128f-simple/clean)
set(PQC_SRCS ${PQC}/common/fips202.c ${PQC}/common/sha2.c)
foreach(d ${ALG_DIRS})
    file(GLOB s ${d}/*.c)
    list(APPEND PQC_SRCS ${s})
endforeach()
file(GLOB MBED_SRCS ${MBED}/library/*.c)    # files whose feature is not enabled in mbedtls_config.h compile to nothing

add_executable(pqc_bench src/main.c src/startup.c ${PQC_SRCS} ${MBED_SRCS})
target_include_directories(pqc_bench PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}/src ${PQC}/common ${PQC}/crypto_kem ${PQC}/crypto_sign ${MBED}/include)
target_compile_definitions(pqc_bench PRIVATE MBEDTLS_CONFIG_FILE="stm32_mbedtls_config.h")
target_compile_options(pqc_bench PRIVATE -O2 -w)
if(ONLY_CLASSICAL)
    target_compile_definitions(pqc_bench PRIVATE ONLY_CLASSICAL=1)
endif()
if(LOOP_MODE)
    target_compile_definitions(pqc_bench PRIVATE LOOP_MODE=1)
endif()
if(WITH_DEBUG_INFO)
    target_compile_options(pqc_bench PRIVATE -g)
endif()
set_target_properties(pqc_bench PROPERTIES SUFFIX ".elf")
target_link_options(pqc_bench PRIVATE -T ${CMAKE_CURRENT_LIST_DIR}/src/linker.ld -Wl,-Map=pqc_bench.map)

add_custom_command(TARGET pqc_bench POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -O binary pqc_bench.elf pqc_bench.bin
    COMMAND ${CMAKE_SIZE} pqc_bench.elf)

