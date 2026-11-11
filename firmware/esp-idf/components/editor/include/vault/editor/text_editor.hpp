/**
 * @file text_editor.hpp
 * @brief Estado puro del editor de texto operado por encoder.
 * @ingroup user_interface
 */
#pragma once

#include <cstddef>
#include <cstdint>

namespace vault::editor {

/** @brief Panel activo del editor de texto. */
enum class View : std::uint8_t {
    CharacterSelection,
    ActionMenu,
};

/** @brief Alfabeto actualmente disponible para seleccionar caracteres. */
enum class Mode : std::uint8_t {
    Lowercase,
    Uppercase,
    Digits,
    Symbols,
};

/** @brief Accion seleccionable desde el menu del editor. */
enum class Action : std::uint8_t {
    Alphabetic,
    Digits,
    Symbols,
    Finish,
    Cancel,
};

/**
 * @brief Estado de interaccion independiente del framebuffer y del texto.
 *
 * ProductController conserva la transaccion de texto y UiFrame representa la
 * vista efimera. Esta clase solo decide la seleccion y sus transiciones.
 */
class TextEditorState final {
public:
    explicit TextEditorState(bool digits_only = false);

    [[nodiscard]] View view() const;
    [[nodiscard]] Mode mode() const;
    [[nodiscard]] const char* mode_label() const;
    [[nodiscard]] const char* characters() const;
    [[nodiscard]] std::size_t character_count() const;
    [[nodiscard]] std::size_t character_index() const;
    [[nodiscard]] char previous_character() const;
    [[nodiscard]] char selected_character() const;
    [[nodiscard]] char next_character() const;

    [[nodiscard]] std::size_t action_count() const;
    [[nodiscard]] std::size_t action_index() const;
    [[nodiscard]] Action previous_action() const;
    [[nodiscard]] Action selected_action() const;
    [[nodiscard]] Action next_action() const;
    [[nodiscard]] const char* action_label(Action action) const;

    void rotate_clockwise();
    void rotate_counterclockwise();
    void open_action_menu();
    void close_action_menu();
    void apply_mode_action(Action action);

private:
    [[nodiscard]] Action action_at(std::size_t index) const;
    void normalize_character_index();

    bool digits_only_{false};
    View view_{View::CharacterSelection};
    Mode mode_{Mode::Lowercase};
    Mode last_alphabetic_mode_{Mode::Lowercase};
    std::size_t character_index_{0};
    std::size_t action_index_{0};
};

}  // namespace vault::editor
