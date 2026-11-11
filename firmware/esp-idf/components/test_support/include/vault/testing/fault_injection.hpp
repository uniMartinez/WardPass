/**
 * @file fault_injection.hpp
 * @brief Puntos controlados de fallo para validar atomicidad y recuperacion.
 * @ingroup test_support
 */
#pragma once

#include <cstdint>

namespace vault::testing {

/** @brief Lugares instrumentados donde una prueba puede forzar un error. */
enum class FaultPoint : std::uint8_t {
    BeforeEepromPageWrite = 0,
    AfterEepromPageWrite,
    BeforeFpm10aCommand,
    AfterFpm10aCommand,
    BeforeBiometricErase,
    AfterBiometricErase,
    BeforeBiometricPreparedWrite,
    AfterBiometricPreparedWrite,
    AfterBiometricPreparedVerify,
    BeforeBiometricCommitWrite,
    AfterBiometricCommitWrite,
    AfterBiometricCommitVerify,
    Count,
};

/**
 * @brief Programa un fallo para una visita futura al punto indicado.
 * @param point Punto de inyeccion que se debe armar.
 * @param hits_until_failure Numero de visitas antes de activar el fallo.
 */
void arm_fault(FaultPoint point, std::uint32_t hits_until_failure = 1);

/** @brief Desarma todos los puntos de fallo. */
void clear_faults();

/**
 * @brief Registra una visita y consulta si corresponde fallar.
 * @param point Punto de inyeccion visitado.
 * @return `true` solo en la visita programada.
 */
[[nodiscard]] bool should_fail(FaultPoint point);

}  // namespace vault::testing
