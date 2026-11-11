/**
 * @file animation.hpp
 * @brief Estado temporal de animaciones y progreso de la OLED.
 * @ingroup user_interface
 */
#pragma once

#include <cstdint>

namespace vault::ui {

/** @brief Progreso y fase que avanzan con un reloj proporcionado. */
struct AnimationState {
    std::uint32_t last_update_ms{0};
    std::uint8_t phase{0};
    std::uint8_t displayed_progress{0};

    /**
     * @brief Avanza la fase cuando transcurre el intervalo configurado.
     * @param now_ms Tiempo monotono actual.
     * @param interval_ms Periodo minimo entre fases.
     * @param phase_count Numero de fases del ciclo.
     * @param target_progress Progreso al que debe acercarse la animacion.
     * @return `true` si cambio una propiedad visible.
     */
    [[nodiscard]] bool advance(std::uint32_t now_ms,
                               std::uint32_t interval_ms,
                               std::uint8_t phase_count,
                               std::uint8_t target_progress);
};

}  // namespace vault::ui
