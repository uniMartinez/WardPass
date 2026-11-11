idf_component_register(
    SRCS "biometric_record_codec.cpp"
    INCLUDE_DIRS "include"
    REQUIRES crypto
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
