idf_component_register(
    SRCS
        "fpm10a.cpp"
        "fpm10a_protocol.cpp"
    INCLUDE_DIRS "include"
    REQUIRES auth board esp_driver_uart esp_system esp_timer freertos nvs_flash
             test_support
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
