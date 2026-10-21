cmake_minimum_required(VERSION 3.13)

set(PICO_BOARD pico_w CACHE STRING "Board type")
set(PICO_SDK_PATH ${CMAKE_CURRENT_LIST_DIR}/../third_party/pico-sdk)
include(${PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(pqc_bench_pico C CXX ASM)
set(CMAKE_C_STANDARD 11)
pico_sdk_init()

# PQClean portable "clean" C, shared with the other MCU projects
set(PQC ${CMAKE_CURRENT_LIST_DIR}/../third_party/PQClean)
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

add_executable(pqc_bench src/main.c ${PQC_SRCS})
target_include_directories(pqc_bench PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}/src ${PQC}/common ${PQC}/crypto_kem ${PQC}/crypto_sign)
target_compile_options(pqc_bench PRIVATE -O2 -w)

# -DWITH_DEBUG_INFO=ON adds -g only (same code), so `nm -l` can attribute symbol sizes to source files
if(WITH_DEBUG_INFO)
    target_compile_options(pqc_bench PRIVATE -g)
endif()

# idf.py-style switches: cmake -DONLY_CLASSICAL=ON / -DLOOP_MODE=ON
if(ONLY_CLASSICAL)
    target_compile_definitions(pqc_bench PRIVATE ONLY_CLASSICAL=1)
endif()
if(LOOP_MODE)
    target_compile_definitions(pqc_bench PRIVATE LOOP_MODE=1)
endif()

target_link_libraries(pqc_bench pico_stdlib pico_mbedtls)
pico_enable_stdio_usb(pqc_bench 1)
pico_enable_stdio_uart(pqc_bench 0)
pico_add_extra_outputs(pqc_bench)
