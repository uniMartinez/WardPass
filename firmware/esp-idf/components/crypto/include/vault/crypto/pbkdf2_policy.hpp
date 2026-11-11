#pragma once

#include <cstdint>

namespace vault::crypto {

// Coste fijo para las credenciales maestras y los sobres de recuperacion.
// La lectura utiliza los parametros autenticados que contiene cada registro.
inline constexpr std::uint32_t kProductPbkdf2Iterations = 370'000;

}  // namespace vault::crypto
