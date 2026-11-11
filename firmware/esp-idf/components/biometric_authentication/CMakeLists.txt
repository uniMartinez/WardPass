idf_component_register(
    SRCS "biometric_authentication_service.cpp"
    INCLUDE_DIRS "include"
    REQUIRES auth biometric biometric_store crypto fingerprint
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
