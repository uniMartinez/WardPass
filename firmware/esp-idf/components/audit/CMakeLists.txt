idf_component_register(
    SRCS "audit_log.cpp"
    INCLUDE_DIRS "include"
    REQUIRES esp_timer nvs_flash
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
