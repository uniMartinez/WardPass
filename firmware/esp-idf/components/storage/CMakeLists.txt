idf_component_register(
    SRCS "eeprom24lc512.cpp"
    INCLUDE_DIRS "include"
    REQUIRES board esp_driver_gpio esp_driver_i2c esp_timer freertos test_support
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
