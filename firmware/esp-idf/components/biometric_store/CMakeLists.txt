idf_component_register(
    SRCS "biometric_template_store.cpp"
    INCLUDE_DIRS "include"
    REQUIRES biometric crypto esp_partition test_support
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
