idf_component_register(
    SRCS "crypto_service.cpp"
    INCLUDE_DIRS "include"
    REQUIRES esp_hw_support mbedtls freertos
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
