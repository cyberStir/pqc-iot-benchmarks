idf_component_register(SRCS "main.c"
                       INCLUDE_DIRS "."
                       REQUIRES pqclean_component mbedtls esp_timer esp_hw_support freertos heap esp_driver_uart)

# idf.py -DONLY_CLASSICAL=ON build   -> skip the PQC algorithms, run only X25519 / ECDSA P-256
if(ONLY_CLASSICAL)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE ONLY_CLASSICAL=1)
endif()

# idf.py -DLOOP_MODE=ON build   -> energy-measurement firmware (see main.c)
if(LOOP_MODE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE LOOP_MODE=1)
endif()
