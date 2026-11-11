#include "vault/usb/keyboard_map.hpp"

#include "class/hid/hid.h"

namespace vault::usb {
namespace {

KeyStroke us_key(const char character) {
    if (character >= 'a' && character <= 'z') {
        return {0, static_cast<std::uint8_t>(HID_KEY_A + character - 'a'), true};
    }
    if (character >= 'A' && character <= 'Z') {
        return {KEYBOARD_MODIFIER_LEFTSHIFT,
                static_cast<std::uint8_t>(HID_KEY_A + character - 'A'), true};
    }
    if (character >= '1' && character <= '9') {
        return {0, static_cast<std::uint8_t>(HID_KEY_1 + character - '1'), true};
    }
    if (character == '0') return {0, HID_KEY_0, true};
    if (character == ' ') return {0, HID_KEY_SPACE, true};
    if (character == '\t') return {0, HID_KEY_TAB, true};
    if (character == '\n' || character == '\r') return {0, HID_KEY_ENTER, true};
    switch (character) {
        case '!': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_1, true};
        case '@': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_2, true};
        case '#': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_3, true};
        case '$': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_4, true};
        case '%': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_5, true};
        case '^': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_6, true};
        case '&': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_7, true};
        case '*': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_8, true};
        case '(': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_9, true};
        case ')': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_0, true};
        case '-': return {0, HID_KEY_MINUS, true};
        case '_': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_MINUS, true};
        case '=': return {0, HID_KEY_EQUAL, true};
        case '+': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_EQUAL, true};
        case '[': return {0, HID_KEY_BRACKET_LEFT, true};
        case '{': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_BRACKET_LEFT, true};
        case ']': return {0, HID_KEY_BRACKET_RIGHT, true};
        case '}': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_BRACKET_RIGHT, true};
        case '\\': return {0, HID_KEY_BACKSLASH, true};
        case '|': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_BACKSLASH, true};
        case ';': return {0, HID_KEY_SEMICOLON, true};
        case ':': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_SEMICOLON, true};
        case '\'': return {0, HID_KEY_APOSTROPHE, true};
        case '"': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_APOSTROPHE, true};
        case '`': return {0, HID_KEY_GRAVE, true};
        case '~': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_GRAVE, true};
        case ',': return {0, HID_KEY_COMMA, true};
        case '<': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_COMMA, true};
        case '.': return {0, HID_KEY_PERIOD, true};
        case '>': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_PERIOD, true};
        case '/': return {0, HID_KEY_SLASH, true};
        case '?': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_SLASH, true};
        default: return {};
    }
}

KeyStroke latam_key(const char character) {
    if ((character >= 'a' && character <= 'z') ||
        (character >= 'A' && character <= 'Z') ||
        (character >= '0' && character <= '9') || character == ' ' ||
        character == '\t' || character == '\n' || character == '\r' ||
        character == ',' || character == '.') {
        return us_key(character);
    }
    switch (character) {
        case '!': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_1, true};
        case '"': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_2, true};
        case '#': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_3, true};
        case '$': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_4, true};
        case '%': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_5, true};
        case '&': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_6, true};
        case '/': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_7, true};
        case '(': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_8, true};
        case ')': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_9, true};
        case '=': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_0, true};
        case '\'': return {0, HID_KEY_MINUS, true};
        case '?': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_MINUS, true};
        case '@': return {KEYBOARD_MODIFIER_RIGHTALT, HID_KEY_Q, true};
        case '|': return {KEYBOARD_MODIFIER_RIGHTALT, HID_KEY_1, true};
        case '~': return {KEYBOARD_MODIFIER_RIGHTALT, HID_KEY_BRACKET_RIGHT, true};
        case '+': return {0, HID_KEY_BRACKET_RIGHT, true};
        case '*': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_BRACKET_RIGHT, true};
        case '}': return {0, HID_KEY_BACKSLASH, true};
        case ']': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_BACKSLASH, true};
        case '`': return {KEYBOARD_MODIFIER_RIGHTALT, HID_KEY_BACKSLASH, true};
        case '-': return {0, HID_KEY_SLASH, true};
        case '_': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_SLASH, true};
        case ';': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_COMMA, true};
        case ':': return {KEYBOARD_MODIFIER_LEFTSHIFT, HID_KEY_PERIOD, true};
        default: return {};
    }
}

}  // namespace

KeyStroke key_for(const KeyboardLayout layout, const char character) {
    return layout == KeyboardLayout::UnitedStates ? us_key(character)
                                                   : latam_key(character);
}

bool text_supported(const KeyboardLayout layout, const char* text) {
    if (text == nullptr) {
        return false;
    }
    while (*text != '\0') {
        if (!key_for(layout, *text++).valid) {
            return false;
        }
    }
    return true;
}

}  // namespace vault::usb
