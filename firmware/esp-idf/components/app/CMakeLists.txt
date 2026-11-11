idf_component_register(
    SRCS
        "app_controller.cpp"
        "event_queue.cpp"
        "state_machine.cpp"
    INCLUDE_DIRS "include"
    REQUIRES domain freertos led ui
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
