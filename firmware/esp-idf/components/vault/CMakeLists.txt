idf_component_register(
    SRCS "account_repository.cpp" "password_generator.cpp"
    INCLUDE_DIRS "include"
    REQUIRES crypto storage
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
