//! Linux physical keys (`winit::keyboard::KeyCode`) mapped to Win32 virtual
//! keys and set 1 scan codes (with `0xe0` in the high byte for extended keys).

use std::cell::Cell;
use winit::keyboard::KeyCode;

/// One physical key: the virtual key a Win32 message carries, and its set 1
/// scan code with `0xe0` in the high byte when extended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Key {
    pub vk: u32,
    pub scan: u32,
}

pub(super) fn key(code: KeyCode) -> Option<Key> {
    let (vk, scan) = match code {
        KeyCode::Escape => (0x1b, 0x01),
        KeyCode::Digit1 => (b'1'.into(), 0x02),
        KeyCode::Digit2 => (b'2'.into(), 0x03),
        KeyCode::Digit3 => (b'3'.into(), 0x04),
        KeyCode::Digit4 => (b'4'.into(), 0x05),
        KeyCode::Digit5 => (b'5'.into(), 0x06),
        KeyCode::Digit6 => (b'6'.into(), 0x07),
        KeyCode::Digit7 => (b'7'.into(), 0x08),
        KeyCode::Digit8 => (b'8'.into(), 0x09),
        KeyCode::Digit9 => (b'9'.into(), 0x0a),
        KeyCode::Digit0 => (b'0'.into(), 0x0b),
        KeyCode::Minus => (0xbd, 0x0c),
        KeyCode::Equal => (0xbb, 0x0d),
        KeyCode::Backspace => (0x08, 0x0e),
        KeyCode::Tab => (0x09, 0x0f),
        KeyCode::KeyQ => (b'Q'.into(), 0x10),
        KeyCode::KeyW => (b'W'.into(), 0x11),
        KeyCode::KeyE => (b'E'.into(), 0x12),
        KeyCode::KeyR => (b'R'.into(), 0x13),
        KeyCode::KeyT => (b'T'.into(), 0x14),
        KeyCode::KeyY => (b'Y'.into(), 0x15),
        KeyCode::KeyU => (b'U'.into(), 0x16),
        KeyCode::KeyI => (b'I'.into(), 0x17),
        KeyCode::KeyO => (b'O'.into(), 0x18),
        KeyCode::KeyP => (b'P'.into(), 0x19),
        KeyCode::BracketLeft => (0xdb, 0x1a),
        KeyCode::BracketRight => (0xdd, 0x1b),
        KeyCode::Enter => (0x0d, 0x1c),
        KeyCode::ControlLeft => (0x11, 0x1d),
        KeyCode::KeyA => (b'A'.into(), 0x1e),
        KeyCode::KeyS => (b'S'.into(), 0x1f),
        KeyCode::KeyD => (b'D'.into(), 0x20),
        KeyCode::KeyF => (b'F'.into(), 0x21),
        KeyCode::KeyG => (b'G'.into(), 0x22),
        KeyCode::KeyH => (b'H'.into(), 0x23),
        KeyCode::KeyJ => (b'J'.into(), 0x24),
        KeyCode::KeyK => (b'K'.into(), 0x25),
        KeyCode::KeyL => (b'L'.into(), 0x26),
        KeyCode::Semicolon => (0xba, 0x27),
        KeyCode::Quote => (0xde, 0x28),
        KeyCode::Backquote => (0xc0, 0x29),
        KeyCode::ShiftLeft => (0x10, 0x2a),
        KeyCode::Backslash => (0xdc, 0x2b),
        KeyCode::KeyZ => (b'Z'.into(), 0x2c),
        KeyCode::KeyX => (b'X'.into(), 0x2d),
        KeyCode::KeyC => (b'C'.into(), 0x2e),
        KeyCode::KeyV => (b'V'.into(), 0x2f),
        KeyCode::KeyB => (b'B'.into(), 0x30),
        KeyCode::KeyN => (b'N'.into(), 0x31),
        KeyCode::KeyM => (b'M'.into(), 0x32),
        KeyCode::Comma => (0xbc, 0x33),
        KeyCode::Period => (0xbe, 0x34),
        KeyCode::Slash => (0xbf, 0x35),
        KeyCode::ShiftRight => (0x10, 0x36),
        KeyCode::NumpadMultiply => (0x6a, 0x37),
        KeyCode::AltLeft => (0x12, 0x38),
        KeyCode::Space => (0x20, 0x39),
        KeyCode::CapsLock => (0x14, 0x3a),
        KeyCode::F1 => (0x70, 0x3b),
        KeyCode::F2 => (0x71, 0x3c),
        KeyCode::F3 => (0x72, 0x3d),
        KeyCode::F4 => (0x73, 0x3e),
        KeyCode::F5 => (0x74, 0x3f),
        KeyCode::F6 => (0x75, 0x40),
        KeyCode::F7 => (0x76, 0x41),
        KeyCode::F8 => (0x77, 0x42),
        KeyCode::F9 => (0x78, 0x43),
        KeyCode::F10 => (0x79, 0x44),
        KeyCode::NumLock => (0x90, 0xe045),
        KeyCode::ScrollLock => (0x91, 0x46),
        KeyCode::Numpad7 => (0x67, 0x47),
        KeyCode::Numpad8 => (0x68, 0x48),
        KeyCode::Numpad9 => (0x69, 0x49),
        KeyCode::NumpadSubtract => (0x6d, 0x4a),
        KeyCode::Numpad4 => (0x64, 0x4b),
        KeyCode::Numpad5 => (0x65, 0x4c),
        KeyCode::Numpad6 => (0x66, 0x4d),
        KeyCode::NumpadAdd => (0x6b, 0x4e),
        KeyCode::Numpad1 => (0x61, 0x4f),
        KeyCode::Numpad2 => (0x62, 0x50),
        KeyCode::Numpad3 => (0x63, 0x51),
        KeyCode::Numpad0 => (0x60, 0x52),
        KeyCode::NumpadDecimal => (0x6e, 0x53),
        KeyCode::IntlBackslash => (0xe2, 0x56),
        KeyCode::F11 => (0x7a, 0x57),
        KeyCode::F12 => (0x7b, 0x58),
        KeyCode::F13 => (0x7c, 0x64),
        KeyCode::F14 => (0x7d, 0x65),
        KeyCode::F15 => (0x7e, 0x66),
        KeyCode::F16 => (0x7f, 0x67),
        KeyCode::F17 => (0x80, 0x68),
        KeyCode::F18 => (0x81, 0x69),
        KeyCode::F19 => (0x82, 0x6a),
        KeyCode::F20 => (0x83, 0x6b),
        KeyCode::IntlRo => (0xe2, 0x73),
        KeyCode::Convert => (0x1c, 0x79),
        KeyCode::NonConvert => (0x1d, 0x7b),
        KeyCode::IntlYen => (0xdc, 0x7d),
        KeyCode::NumpadEnter => (0x0d, 0xe01c),
        KeyCode::ControlRight => (0x11, 0xe01d),
        KeyCode::NumpadDivide => (0x6f, 0xe035),
        KeyCode::PrintScreen => (0x2c, 0xe037),
        KeyCode::AltRight => (0x12, 0xe038),
        KeyCode::Home => (0x24, 0xe047),
        KeyCode::ArrowUp => (0x26, 0xe048),
        KeyCode::PageUp => (0x21, 0xe049),
        KeyCode::ArrowLeft => (0x25, 0xe04b),
        KeyCode::ArrowRight => (0x27, 0xe04d),
        KeyCode::End => (0x23, 0xe04f),
        KeyCode::ArrowDown => (0x28, 0xe050),
        KeyCode::PageDown => (0x22, 0xe051),
        KeyCode::Insert => (0x2d, 0xe052),
        KeyCode::Delete => (0x2e, 0xe053),
        KeyCode::ContextMenu => (0x5d, 0xe05d),
        KeyCode::Pause => (0x13, 0x45),
        _ => return None,
    };
    Some(Key { vk, scan })
}

/// A press belongs to the fullscreen shortcut until its release, even if Alt
/// changes in between. A fresh press decides anew after a lost key-up.
pub(super) fn fullscreen_key(
    code: KeyCode,
    down: bool,
    repeat: bool,
    alt: bool,
    enter: &Cell<bool>,
) -> bool {
    match code {
        KeyCode::F11 => true,
        KeyCode::Enter if down && !repeat => {
            enter.set(alt);
            alt
        }
        KeyCode::Enter if down => enter.get(),
        KeyCode::Enter => enter.replace(false),
        _ => false,
    }
}

pub(super) const WM_KEYDOWN: u32 = 0x100;
pub(super) const WM_KEYUP: u32 = 0x101;
pub(super) const WM_SYSKEYDOWN: u32 = 0x104;
pub(super) const WM_SYSKEYUP: u32 = 0x105;

/// The Win32 message, wParam, and lParam for `key`.
pub(super) fn message(key: Key, down: bool, repeat: bool, alt: bool) -> (u32, u32, u32) {
    let system = alt || key.vk == 0x79;
    let message = match (down, system) {
        (true, false) => WM_KEYDOWN,
        (false, false) => WM_KEYUP,
        (true, true) => WM_SYSKEYDOWN,
        (false, true) => WM_SYSKEYUP,
    };
    let lparam = 1
        | (key.scan & 0xff) << 16
        | u32::from(key.scan >> 8 == 0xe0) << 24
        | u32::from(alt) << 29
        | u32::from(repeat || !down) << 30
        | u32::from(!down) << 31;
    (message, key.vk, lparam)
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: HOST-VIEW-5
    #[test]
    fn fullscreen_gestures_do_not_leak_repeats_or_releases() {
        let enter = Cell::new(false);
        for code in [KeyCode::Enter, KeyCode::F11] {
            assert!(fullscreen_key(code, true, false, true, &enter));
            assert!(fullscreen_key(code, true, true, false, &enter));
            assert!(fullscreen_key(code, false, false, false, &enter));
        }
        // Holding ordinary Enter, then pressing Alt must not steal its key-up.
        assert!(!fullscreen_key(KeyCode::Enter, true, false, false, &enter));
        assert!(!fullscreen_key(KeyCode::Enter, true, true, true, &enter));
        assert!(!fullscreen_key(KeyCode::Enter, false, false, true, &enter));
    }

    #[test]
    fn linux_keycodes_match_win32_vk_and_set1_scancodes() {
        assert_eq!(
            key(KeyCode::KeyA),
            Some(Key {
                vk: 0x41,
                scan: 0x1e
            })
        );
        assert_eq!(
            key(KeyCode::Enter),
            Some(Key {
                vk: 0x0d,
                scan: 0x1c
            })
        );
        assert_eq!(
            key(KeyCode::NumpadEnter),
            Some(Key {
                vk: 0x0d,
                scan: 0xe01c
            })
        );
        assert_eq!(
            key(KeyCode::ArrowLeft),
            Some(Key {
                vk: 0x25,
                scan: 0xe04b
            })
        );
        assert_eq!(
            key(KeyCode::ControlRight),
            Some(Key {
                vk: 0x11,
                scan: 0xe01d
            })
        );
        let (msg, vk, lp) = message(key(KeyCode::KeyA).unwrap(), true, false, false);
        assert_eq!((msg, vk, lp), (WM_KEYDOWN, 0x41, 0x001e_0001));
    }
}
