idf_component_register(
    SRCS "app_main.cpp"
    INCLUDE_DIRS "."
    REQUIRES nvs_flash product
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
