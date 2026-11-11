idf_component_register(
    SRCS "product_controller.cpp" "quick_account_date.cpp" "audit_clock.cpp" "backup_reminder.cpp" "rtc_lockout_timer.cpp"
    INCLUDE_DIRS "include"
    REQUIRES auth audit biometric biometric_authentication
             biometric_enrollment biometric_store crypto domain editor encoder
             esp_system fingerprint freertos led nvs_flash recovery_backup
             storage ui vault_usb vault board esp_driver_i2c
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)
