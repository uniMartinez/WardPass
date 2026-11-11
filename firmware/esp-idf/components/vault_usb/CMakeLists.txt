idf_component_register(
    SRCS
        "keyboard_map.cpp"
        "usb_composite.cpp"
    INCLUDE_DIRS "include"
    REQUIRES esp_tinyusb freertos
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
