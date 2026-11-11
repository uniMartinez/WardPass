idf_component_register(
    SRCS "button_gesture.cpp"
         "encoder_input.cpp"
    INCLUDE_DIRS "include"
    REQUIRES app board domain esp_driver_gpio freertos
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
