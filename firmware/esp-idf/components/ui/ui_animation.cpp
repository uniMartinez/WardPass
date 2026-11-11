#include "vault/ui/animation.hpp"

#include <algorithm>

namespace vault::ui {

bool AnimationState::advance(const std::uint32_t now_ms,
                             const std::uint32_t interval_ms,
                             const std::uint8_t phase_count,
                             const std::uint8_t target_progress) {
    if (interval_ms != 0 && now_ms - last_update_ms < interval_ms) return false;
    last_update_ms = now_ms;

    bool changed = false;
    if (phase_count != 0) {
        phase = static_cast<std::uint8_t>((phase + 1) % phase_count);
        changed = true;
    }

    const auto target = std::min<std::uint8_t>(target_progress, 100);
    if (displayed_progress < target) {
        ++displayed_progress;
        changed = true;
    } else if (displayed_progress > target) {
        --displayed_progress;
        changed = true;
    }
    return changed;
}

}  // namespace vault::ui
