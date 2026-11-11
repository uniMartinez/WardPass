/**
 * @file app_controller.hpp
 * @brief Bucle de aplicacion, temporizador de inactividad y renderizado.
 * @ingroup application
 */
#pragma once

#include <cstdint>

#include "freertos/FreeRTOS.h"
#include "freertos/timers.h"

#include "vault/app/event_queue.hpp"
#include "vault/app/state_machine.hpp"
#include "vault/led/status_led.hpp"
#include "vault/ui/display.hpp"

namespace vault::app {

/**
 * @brief Coordina eventos, transiciones, pantalla y bloqueo por inactividad.
 *
 * Las dependencias son referencias no propietarias y deben sobrevivir al
 * controlador. El bucle run() no retorna.
 */
class AppController final {
public:
    /** @brief Construye el controlador sin iniciar tareas ni temporizadores. */
    AppController(EventQueue& event_queue,
                  StateMachine& state_machine,
                  vault::ui::Display& display,
                  const char* firmware_version,
                  vault::led::StatusLed* status_led = nullptr);
    ~AppController();

    AppController(const AppController&) = delete;
    AppController& operator=(const AppController&) = delete;

    /** @brief Inicia el estado de aplicacion y su temporizador de inactividad. */
    void start();
    /** @brief Consume eventos de la cola indefinidamente. */
    [[noreturn]] void run();
    /** @brief Procesa un evento y renderiza la transicion resultante. */
    void handle(vault::domain::Event event);

private:
    static constexpr std::uint32_t kSessionTimeoutMs = 120'000;

    static void inactivity_timer_callback(TimerHandle_t timer);
    void render(const vault::domain::TransitionResult& transition);
    void update_inactivity_timer(vault::domain::Event event,
                                 const vault::domain::TransitionResult& transition);

    EventQueue& event_queue_;
    StateMachine& state_machine_;
    vault::ui::Display& display_;
    const char* firmware_version_;
    vault::led::StatusLed* status_led_;
    TimerHandle_t inactivity_timer_{nullptr};
};

}  // namespace vault::app
