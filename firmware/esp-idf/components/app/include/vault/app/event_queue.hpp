/**
 * @file event_queue.hpp
 * @brief Cola FreeRTOS tipada para eventos de dominio.
 * @ingroup application
 */
#pragma once

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

#include "vault/domain/event.hpp"

namespace vault::app {

/** @brief Cola RAII de eventos de dominio apta para tarea e ISR. */
class EventQueue final {
public:
    EventQueue();
    ~EventQueue();

    EventQueue(const EventQueue&) = delete;
    EventQueue& operator=(const EventQueue&) = delete;

    /** @return `true` cuando la cola FreeRTOS fue creada. */
    [[nodiscard]] bool valid() const;
    /** @brief Publica un evento desde contexto de tarea. */
    [[nodiscard]] bool post(vault::domain::Event event, TickType_t wait_ticks = 0);
    /** @brief Publica un evento desde una ISR sin bloquear. */
    [[nodiscard]] bool post_from_isr(vault::domain::Event event);
    /** @brief Recibe el siguiente evento, esperando como maximo wait_ticks. */
    [[nodiscard]] bool receive(vault::domain::Event& event, TickType_t wait_ticks);

private:
    static constexpr UBaseType_t kQueueLength = 16;
    QueueHandle_t handle_{nullptr};
};

}  // namespace vault::app
