/** @brief Temporizador PCF8563 exclusivo del bloqueo. No cambia fecha, CLKOUT o alarmas. */
#pragma once
#include "vault/auth/authentication_service.hpp"
namespace vault::product {
class RtcLockoutTimer final : public vault::auth::LockoutTimer {
public:
    esp_err_t start(std::uint32_t duration_ms) override;
    esp_err_t resume(std::uint32_t duration_ms, std::uint32_t& remaining_ms) override;
    esp_err_t clear() override;
};
} // namespace vault::product
