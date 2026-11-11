/**
 * @file app_controller.cpp
 * @brief Adaptacion de eventos y acciones de StateMachine a UI y LED.
 */
#include "vault/app/app_controller.hpp"

#include "esp_log.h"

namespace vault::app {
namespace {
constexpr char kTag[] = "app_controller";
}

AppController::AppController(EventQueue& event_queue,
                             StateMachine& state_machine,
                             vault::ui::Display& display,
                             const char* firmware_version,
                             vault::led::StatusLed* status_led)
    : event_queue_(event_queue),
      state_machine_(state_machine),
      display_(display),
      firmware_version_(firmware_version),
      status_led_(status_led),
      inactivity_timer_(xTimerCreate("session_idle",
                                    pdMS_TO_TICKS(kSessionTimeoutMs),
                                    pdFALSE,
                                    this,
                                    inactivity_timer_callback)) {}

AppController::~AppController() {
    if (inactivity_timer_ != nullptr) {
        xTimerDelete(inactivity_timer_, 0);
    }
}

void AppController::start() {
    handle(vault::domain::Event::BootOk);
}

[[noreturn]] void AppController::run() {
    while (true) {
        vault::domain::Event event{};
        if (event_queue_.receive(event, portMAX_DELAY)) {
            handle(event);
        }
    }
}

/**
 * @details Entrega un evento a StateMachine, aplica su accion y actualiza el
 * temporizador de inactividad segun el estado resultante.
 */
void AppController::handle(const vault::domain::Event event) {
    const auto transition = state_machine_.dispatch(event);
    if (transition.error != vault::domain::TransitionError::None) {
        ESP_LOGW(kTag, "Evento no permitido en el estado actual");
        return;
    }

    update_inactivity_timer(event, transition);
    render(transition);
}

void AppController::inactivity_timer_callback(const TimerHandle_t timer) {
    auto* controller = static_cast<AppController*>(pvTimerGetTimerID(timer));
    if (controller != nullptr &&
        !controller->event_queue_.post(vault::domain::Event::InactivityTimeout)) {
        ESP_LOGE(kTag, "No se pudo publicar TIMEOUT");
    }
}

/**
 * @details Traduce una accion de dominio en efectos de display, LED y limpieza
 * de sesion. La maquina de estados permanece independiente de estos adaptadores.
 */
void AppController::render(const vault::domain::TransitionResult& transition) {
    switch (transition.action) {
        case vault::domain::Action::RenderLocked:
            display_.clear_sensitive();
            display_.render_locked(firmware_version_);
            if (status_led_ != nullptr) {
                status_led_->set(vault::led::Status::Locked);
            }
            break;
        case vault::domain::Action::RenderMainMenu:
        case vault::domain::Action::RenderSelection:
            display_.render_main_menu(state_machine_.selected_menu_item());
            if (status_led_ != nullptr) {
                status_led_->set(vault::led::Status::SessionActive);
            }
            break;
        case vault::domain::Action::ClearSession:
            display_.clear_sensitive();
            display_.render_locked(firmware_version_);
            if (status_led_ != nullptr) {
                status_led_->set(vault::led::Status::Locked);
            }
            break;
        case vault::domain::Action::FeatureUnavailable:
            display_.render_feature_unavailable();
            break;
        case vault::domain::Action::None:
            break;
    }
}

void AppController::update_inactivity_timer(
    const vault::domain::Event event,
    const vault::domain::TransitionResult& transition) {
    if (inactivity_timer_ == nullptr) {
        return;
    }

    if (transition.next_state == vault::domain::State::Locked) {
        xTimerStop(inactivity_timer_, 0);
        return;
    }

    if (transition.next_state == vault::domain::State::MainMenu) {
        if (transition.previous_state != vault::domain::State::MainMenu) {
            xTimerStart(inactivity_timer_, 0);
        } else if (event != vault::domain::Event::InactivityTimeout) {
            xTimerReset(inactivity_timer_, 0);
        }
    }
}

}  // namespace vault::app
