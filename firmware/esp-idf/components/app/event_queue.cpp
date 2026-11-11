#include "vault/app/event_queue.hpp"

namespace vault::app {

EventQueue::EventQueue()
    : handle_(xQueueCreate(kQueueLength, sizeof(vault::domain::Event))) {}

EventQueue::~EventQueue() {
    if (handle_ != nullptr) {
        vQueueDelete(handle_);
    }
}

bool EventQueue::valid() const {
    return handle_ != nullptr;
}

bool EventQueue::post(const vault::domain::Event event, const TickType_t wait_ticks) {
    return handle_ != nullptr && xQueueSend(handle_, &event, wait_ticks) == pdTRUE;
}

bool EventQueue::post_from_isr(const vault::domain::Event event) {
    if (handle_ == nullptr) {
        return false;
    }

    BaseType_t higher_priority_task_woken = pdFALSE;
    const BaseType_t result =
        xQueueSendFromISR(handle_, &event, &higher_priority_task_woken);
    if (higher_priority_task_woken == pdTRUE) {
        portYIELD_FROM_ISR();
    }
    return result == pdTRUE;
}

bool EventQueue::receive(vault::domain::Event& event, const TickType_t wait_ticks) {
    return handle_ != nullptr && xQueueReceive(handle_, &event, wait_ticks) == pdTRUE;
}

}  // namespace vault::app

