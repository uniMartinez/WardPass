#include "vault/platform/clock.hpp"

#include "esp_timer.h"

namespace vault::platform {
namespace {

class EspClock final : public Clock {
public:
    [[nodiscard]] std::int64_t now_us() const override {
        return esp_timer_get_time();
    }
};

}  // namespace

Clock& system_clock() {
    static EspClock clock;
    return clock;
}

}  // namespace vault::platform
