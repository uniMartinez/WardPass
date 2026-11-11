#pragma once
#include "vault/audit/audit_log.hpp"
namespace vault::product {
// Solo lectura del RTC compartido; no ajusta el reloj. C=0, anos 2000..2099.
[[nodiscard]] bool read_audit_clock(vault::audit::WallTime& out);
}
