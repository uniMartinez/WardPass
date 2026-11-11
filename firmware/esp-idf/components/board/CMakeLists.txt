idf_component_register(INCLUDE_DIRS "include" REQUIRES esp_driver_gpio)

target_compile_features(${COMPONENT_LIB} INTERFACE cxx_std_17)
