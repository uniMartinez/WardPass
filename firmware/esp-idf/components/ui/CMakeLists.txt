idf_component_register(
    SRCS "log_display.cpp"
         "ssd1306_display.cpp"
         "ui_animation.cpp"
         "ui_components.cpp"
         "ui_font.cpp"
         "ui_icons.cpp"
         "ui_primitives.cpp"
         "ui_renderer.cpp"
    INCLUDE_DIRS "include"
    REQUIRES board esp_driver_i2c esp_lcd log
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
