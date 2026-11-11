#include "vault/editor/text_editor.hpp"

#include <array>
#include <cstring>

namespace vault::editor {
namespace {

constexpr char kLowercase[] = "abcdefghijklmnopqrstuvwxyz";
constexpr char kUppercase[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
constexpr char kDigits[] = "0123456789";
// Coincide con los símbolos confiables del generador y añade el espacio que
// necesitan nombres, URL y notas introducidos localmente.
constexpr char kSymbols[] = " !#$%&()*+-./:=?@_";

constexpr std::array<Action, 5> kTextActions{
    Action::Alphabetic,
    Action::Digits,
    Action::Symbols,
    Action::Finish,
    Action::Cancel,
};

constexpr std::array<Action, 3> kDigitActions{
    Action::Digits,
    Action::Finish,
    Action::Cancel,
};

}  // namespace

TextEditorState::TextEditorState(const bool digits_only)
    : digits_only_(digits_only),
      mode_(digits_only ? Mode::Digits : Mode::Lowercase) {}

View TextEditorState::view() const {
    return view_;
}

Mode TextEditorState::mode() const {
    return mode_;
}

const char* TextEditorState::mode_label() const {
    switch (mode_) {
        case Mode::Lowercase: return "abc";
        case Mode::Uppercase: return "ABC";
        case Mode::Digits: return "123";
        case Mode::Symbols: return "SYM";
    }
    return "?";
}

const char* TextEditorState::characters() const {
    switch (mode_) {
        case Mode::Lowercase: return kLowercase;
        case Mode::Uppercase: return kUppercase;
        case Mode::Digits: return kDigits;
        case Mode::Symbols: return kSymbols;
    }
    return "";
}

std::size_t TextEditorState::character_count() const {
    return std::strlen(characters());
}

std::size_t TextEditorState::character_index() const {
    return character_index_;
}

char TextEditorState::previous_character() const {
    const std::size_t count = character_count();
    return count == 0 ? '\0' : characters()[(character_index_ + count - 1) % count];
}

char TextEditorState::selected_character() const {
    const std::size_t count = character_count();
    return count == 0 ? '\0' : characters()[character_index_ % count];
}

char TextEditorState::next_character() const {
    const std::size_t count = character_count();
    return count == 0 ? '\0' : characters()[(character_index_ + 1) % count];
}

std::size_t TextEditorState::action_count() const {
    return digits_only_ ? kDigitActions.size() : kTextActions.size();
}

std::size_t TextEditorState::action_index() const {
    return action_index_;
}

Action TextEditorState::previous_action() const {
    const std::size_t count = action_count();
    return action_at((action_index_ + count - 1) % count);
}

Action TextEditorState::selected_action() const {
    return action_at(action_index_);
}

Action TextEditorState::next_action() const {
    return action_at((action_index_ + 1) % action_count());
}

const char* TextEditorState::action_label(const Action action) const {
    switch (action) {
        case Action::Alphabetic: return "abc/ABC";
        case Action::Digits: return "123";
        case Action::Symbols: return "SYM";
        case Action::Finish: return "FIN";
        case Action::Cancel: return "CAN";
    }
    return "?";
}

void TextEditorState::rotate_clockwise() {
    if (view_ == View::CharacterSelection) {
        const std::size_t count = character_count();
        if (count != 0) character_index_ = (character_index_ + 1) % count;
        return;
    }
    action_index_ = (action_index_ + 1) % action_count();
}

void TextEditorState::rotate_counterclockwise() {
    if (view_ == View::CharacterSelection) {
        const std::size_t count = character_count();
        if (count != 0) character_index_ = (character_index_ + count - 1) % count;
        return;
    }
    const std::size_t count = action_count();
    action_index_ = (action_index_ + count - 1) % count;
}

void TextEditorState::open_action_menu() {
    view_ = View::ActionMenu;
    action_index_ = 0;
}

void TextEditorState::close_action_menu() {
    view_ = View::CharacterSelection;
}

void TextEditorState::apply_mode_action(const Action action) {
    if (digits_only_) {
        mode_ = Mode::Digits;
        normalize_character_index();
        close_action_menu();
        return;
    }

    switch (action) {
        case Action::Alphabetic:
            if (mode_ == Mode::Lowercase) {
                mode_ = Mode::Uppercase;
            } else if (mode_ == Mode::Uppercase) {
                mode_ = Mode::Lowercase;
            } else {
                mode_ = last_alphabetic_mode_;
            }
            last_alphabetic_mode_ = mode_;
            break;
        case Action::Digits:
            mode_ = Mode::Digits;
            break;
        case Action::Symbols:
            mode_ = Mode::Symbols;
            break;
        case Action::Finish:
        case Action::Cancel:
            return;
    }
    normalize_character_index();
    close_action_menu();
}

Action TextEditorState::action_at(const std::size_t index) const {
    return digits_only_ ? kDigitActions[index % kDigitActions.size()]
                        : kTextActions[index % kTextActions.size()];
}

void TextEditorState::normalize_character_index() {
    const std::size_t count = character_count();
    character_index_ = count == 0 ? 0 : character_index_ % count;
}

}  // namespace vault::editor
