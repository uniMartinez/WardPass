idf_component_register(
    SRCS "raw_sdspi_block_device.cpp" "recovery_backup_format.cpp"
         "recovery_backup_store.cpp" "recovery_configuration_store.cpp"
         "recovery_enrollment_service.cpp" "recovery_restore_service.cpp"
         "recovery_synchronization_service.cpp"
    INCLUDE_DIRS "include"
    REQUIRES auth board crypto esp_driver_gpio esp_driver_sdspi esp_driver_spi
             nvs_flash sdmmc vault
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
