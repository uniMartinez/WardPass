idf_component_register(
    SRCS "authentication_service.cpp"
    INCLUDE_DIRS "include"
    REQUIRES crypto esp_security esp_timer nvs_flash test_support
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
