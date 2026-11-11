#include "vault/testing/fault_injection.hpp"

#include <array>
#include <atomic>
#include <cstddef>

#include "sdkconfig.h"

namespace vault::testing {
namespace {

constexpr std::size_t kFaultPointCount =
    static_cast<std::size_t>(FaultPoint::Count);
std::array<std::atomic<std::uint32_t>, kFaultPointCount> g_remaining_hits{};

[[nodiscard]] std::size_t index(const FaultPoint point) {
    return static_cast<std::size_t>(point);
}

}  // namespace

void arm_fault(const FaultPoint point, const std::uint32_t hits_until_failure) {
#if CONFIG_VAULT_TEST_HOOKS
    if (point != FaultPoint::Count) {
        g_remaining_hits[index(point)].store(hits_until_failure,
                                             std::memory_order_relaxed);
    }
#else
    static_cast<void>(point);
    static_cast<void>(hits_until_failure);
#endif
}

void clear_faults() {
#if CONFIG_VAULT_TEST_HOOKS
    for (auto& remaining : g_remaining_hits) {
        remaining.store(0, std::memory_order_relaxed);
    }
#endif
}

bool should_fail(const FaultPoint point) {
#if CONFIG_VAULT_TEST_HOOKS
    if (point == FaultPoint::Count) {
        return false;
    }
    auto& counter = g_remaining_hits[index(point)];
    std::uint32_t remaining = counter.load(std::memory_order_relaxed);
    while (remaining != 0) {
        if (counter.compare_exchange_weak(remaining,
                                          remaining - 1,
                                          std::memory_order_relaxed)) {
            return remaining == 1;
        }
    }
#else
    static_cast<void>(point);
#endif
    return false;
}

}  // namespace vault::testing
