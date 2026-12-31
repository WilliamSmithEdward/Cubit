use anyhow::{Result, anyhow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    MAPVK_VK_TO_VSC, MapVirtualKeyW, VIRTUAL_KEY, VK_ADD, VK_APPS, VK_BACK, VK_CAPITAL,
    VK_CONTROL, VK_DECIMAL, VK_DELETE, VK_DIVIDE, VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_F2,
    VK_F3, VK_F4, VK_F5, VK_F6, VK_F7, VK_F8, VK_F9, VK_F10, VK_F11, VK_F12, VK_F13, VK_F14,
    VK_F15, VK_F16, VK_F17, VK_F18, VK_F19, VK_F20, VK_F21, VK_F22, VK_F23, VK_F24, VK_HOME,
    VK_INSERT, VK_LCONTROL, VK_LEFT, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MEDIA_NEXT_TRACK,
    VK_MEDIA_PLAY_PAUSE, VK_MEDIA_PREV_TRACK, VK_MENU, VK_MULTIPLY, VK_NEXT, VK_NUMLOCK,
    VK_NUMPAD0, VK_NUMPAD1, VK_NUMPAD2, VK_NUMPAD3, VK_NUMPAD4, VK_NUMPAD5, VK_NUMPAD6,
    VK_NUMPAD7, VK_NUMPAD8, VK_NUMPAD9, VK_OEM_1, VK_OEM_2, VK_OEM_3, VK_OEM_4, VK_OEM_5,
    VK_OEM_6, VK_OEM_7, VK_OEM_COMMA, VK_OEM_MINUS, VK_OEM_PERIOD, VK_OEM_PLUS, VK_PAUSE,
    VK_PRIOR, VK_RCONTROL, VK_RETURN, VK_RIGHT, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SCROLL,
    VK_SHIFT, VK_SNAPSHOT, VK_SPACE, VK_SUBTRACT, VK_TAB, VK_UP, VK_VOLUME_DOWN, VK_VOLUME_MUTE,
    VK_VOLUME_UP, VkKeyScanW,
};

#[derive(Debug, Clone, Copy)]
pub struct KeySpec {
    pub vk: VIRTUAL_KEY,
    pub scan: u16,
    pub extended: bool,
}

impl KeySpec {
    pub fn from_vk(vk: VIRTUAL_KEY) -> Self {
        let scan = unsafe { MapVirtualKeyW(vk.0 as u32, MAPVK_VK_TO_VSC) as u16 };
        let extended = is_extended_vk(vk);
        Self { vk, scan, extended }
    }
}

fn is_extended_vk(vk: VIRTUAL_KEY) -> bool {
    matches!(
        vk,
        VK_LEFT
            | VK_RIGHT
            | VK_UP
            | VK_DOWN
            | VK_PRIOR
            | VK_NEXT
            | VK_HOME
            | VK_END
            | VK_INSERT
            | VK_DELETE
            | VK_DIVIDE
            | VK_NUMLOCK
            | VK_RCONTROL
            | VK_RMENU
            | VK_LWIN
            | VK_RWIN
            | VK_APPS
            | VK_SNAPSHOT
    )
}

/// Parses a single key token into a Win32 virtual key + hardware scan code.
pub fn parse_single_key(token: &str) -> Result<KeySpec> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Empty key token"));
    }
    let lower = trimmed.to_ascii_lowercase();

    let vk = match lower.as_str() {
        "ctrl" | "control" => VK_CONTROL,
        "lctrl" | "lcontrol" => VK_LCONTROL,
        "rctrl" | "rcontrol" => VK_RCONTROL,
        "shift" => VK_SHIFT,
        "lshift" => VK_LSHIFT,
        "rshift" => VK_RSHIFT,
        "alt" | "menu" => VK_MENU,
        "lalt" | "lmenu" => VK_LMENU,
        "ralt" | "rmenu" | "altgr" => VK_RMENU,
        "win" | "lwin" | "super" | "meta" | "cmd" => VK_LWIN,
        "rwin" => VK_RWIN,
        "enter" | "return" | "ret" => VK_RETURN,
        "esc" | "escape" => VK_ESCAPE,
        "tab" => VK_TAB,
        "space" | "spacebar" => VK_SPACE,
        "backspace" | "bs" | "back" => VK_BACK,
        "del" | "delete" => VK_DELETE,
        "ins" | "insert" => VK_INSERT,
        "home" => VK_HOME,
        "end" => VK_END,
        "pageup" | "pgup" | "prior" => VK_PRIOR,
        "pagedown" | "pgdn" | "next" => VK_NEXT,
        "up" | "arrowup" => VK_UP,
        "down" | "arrowdown" => VK_DOWN,
        "left" | "arrowleft" => VK_LEFT,
        "right" | "arrowright" => VK_RIGHT,
        "capslock" | "caps" => VK_CAPITAL,
        "numlock" => VK_NUMLOCK,
        "scrolllock" => VK_SCROLL,
        "printscreen" | "prtsc" | "snapshot" => VK_SNAPSHOT,
        "pause" | "break" => VK_PAUSE,
        "apps" | "contextmenu" => VK_APPS,
        "f1" => VK_F1,
        "f2" => VK_F2,
        "f3" => VK_F3,
        "f4" => VK_F4,
        "f5" => VK_F5,
        "f6" => VK_F6,
        "f7" => VK_F7,
        "f8" => VK_F8,
        "f9" => VK_F9,
        "f10" => VK_F10,
        "f11" => VK_F11,
        "f12" => VK_F12,
        "f13" => VK_F13,
        "f14" => VK_F14,
        "f15" => VK_F15,
        "f16" => VK_F16,
        "f17" => VK_F17,
        "f18" => VK_F18,
        "f19" => VK_F19,
        "f20" => VK_F20,
        "f21" => VK_F21,
        "f22" => VK_F22,
        "f23" => VK_F23,
        "f24" => VK_F24,
        "numpad0" | "num0" => VK_NUMPAD0,
        "numpad1" | "num1" => VK_NUMPAD1,
        "numpad2" | "num2" => VK_NUMPAD2,
        "numpad3" | "num3" => VK_NUMPAD3,
        "numpad4" | "num4" => VK_NUMPAD4,
        "numpad5" | "num5" => VK_NUMPAD5,
        "numpad6" | "num6" => VK_NUMPAD6,
        "numpad7" | "num7" => VK_NUMPAD7,
        "numpad8" | "num8" => VK_NUMPAD8,
        "numpad9" | "num9" => VK_NUMPAD9,
        "add" | "numadd" => VK_ADD,
        "subtract" | "numsub" => VK_SUBTRACT,
        "multiply" | "nummul" => VK_MULTIPLY,
        "divide" | "numdiv" => VK_DIVIDE,
        "decimal" | "numdec" => VK_DECIMAL,
        "volumeup" => VK_VOLUME_UP,
        "volumedown" => VK_VOLUME_DOWN,
        "volumemute" | "mute" => VK_VOLUME_MUTE,
        "mediaplaypause" => VK_MEDIA_PLAY_PAUSE,
        "medianext" => VK_MEDIA_NEXT_TRACK,
        "mediaprev" => VK_MEDIA_PREV_TRACK,
        "plus" | "equal" | "=" => VK_OEM_PLUS,
        "minus" | "-" => VK_OEM_MINUS,
        "comma" | "," => VK_OEM_COMMA,
        "period" | "dot" | "." => VK_OEM_PERIOD,
        "slash" | "/" => VK_OEM_2,
        "backslash" | "\\" => VK_OEM_5,
        "semicolon" | ";" => VK_OEM_1,
        "quote" | "'" => VK_OEM_7,
        "backquote" | "grave" | "`" => VK_OEM_3,
        "bracketleft" | "[" => VK_OEM_4,
        "bracketright" | "]" => VK_OEM_6,
        _ => {
            let mut chars = trimmed.chars();
            if let (Some(ch), None) = (chars.next(), chars.next()) {
                if ch.is_ascii_alphabetic() {
                    VIRTUAL_KEY(ch.to_ascii_uppercase() as u16)
                } else if ch.is_ascii_digit() {
                    VIRTUAL_KEY(ch as u16)
                } else {
                    let res = unsafe { VkKeyScanW(ch as u16) };
                    if res == -1 {
                        return Err(anyhow!("Unknown key '{token}'"));
                    }
                    VIRTUAL_KEY((res & 0xFF) as u16)
                }
            } else {
                return Err(anyhow!("Unknown key '{token}'"));
            }
        }
    };

    Ok(KeySpec::from_vk(vk))
}

/// Parses a chord string like `"Ctrl+Shift+P"`, `"Alt+F4"`, or `"Enter"` into ordered `KeySpec`s.
pub fn parse_key_chord(chord: &str) -> Result<Vec<KeySpec>> {
    let trimmed = chord.trim();
    if trimmed == "+" {
        return Ok(vec![parse_single_key("+")?]);
    }
    let mut keys = Vec::new();
    for part in trimmed.split('+') {
        if part.trim().is_empty() {
            continue;
        }
        keys.push(parse_single_key(part)?);
    }
    if keys.is_empty() {
        return Err(anyhow!("Empty key chord '{chord}'"));
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chords() {
        let chord = parse_key_chord("Ctrl+Shift+P").unwrap();
        assert_eq!(chord.len(), 3);
        assert_eq!(chord[0].vk, VK_CONTROL);
        assert_eq!(chord[1].vk, VK_SHIFT);
        assert_eq!(chord[2].vk, VIRTUAL_KEY(b'P' as u16));
    }
}
