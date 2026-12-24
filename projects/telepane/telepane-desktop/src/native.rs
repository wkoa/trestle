use crate::Result;
use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
use jpeg_encoder::{ColorType, Encoder};
use telepane_input::{DesktopContextGuard, InputError, InputInjector};
use telepane_proto::{ButtonState, DesktopContext, KeyMode, KeyState, MouseButton};

pub(super) struct Guard(pub(super) fn() -> bool);
pub(super) struct Device(pub(super) Enigo);

impl DesktopContextGuard for Guard {
    fn ensure_active_desktop(&mut self) -> std::result::Result<DesktopContext, InputError> {
        if (self.0)() {
            Ok(DesktopContext::UserDesktop)
        } else {
            Err(InputError::PermissionDenied)
        }
    }
}
pub(super) fn device(allowed: fn() -> bool) -> Result<Device> {
    if !allowed() {
        return Err("permission".into());
    }
    Ok(Device(Enigo::new(&Settings {
        open_prompt_to_get_permissions: false,
        ..Settings::default()
    })?))
}
fn fail(e: enigo::InputError) -> InputError {
    InputError::Backend(e.to_string())
}
impl InputInjector for Device {
    fn release_all_modifiers(&mut self) -> std::result::Result<(), InputError> {
        let (keys, scans) = self.0.held();
        for k in keys {
            self.0.key(k, Direction::Release).map_err(fail)?;
        }
        for s in scans {
            self.0.raw(s, Direction::Release).map_err(fail)?;
        }
        Ok(())
    }
    fn inject_pointer_move(
        &mut self,
        _: u32,
        x: u32,
        y: u32,
    ) -> std::result::Result<(), InputError> {
        self.0
            .move_mouse(x as i32, y as i32, Coordinate::Abs)
            .map_err(fail)
    }
    fn inject_pointer_scroll(&mut self, _: f32, y: f32) -> std::result::Result<(), InputError> {
        self.0
            .scroll(y.clamp(-5., 5.) as i32, Axis::Vertical)
            .map_err(fail)
    }
    fn inject_pointer_button(
        &mut self,
        b: MouseButton,
        s: ButtonState,
    ) -> std::result::Result<(), InputError> {
        let b = match b {
            MouseButton::Left => Button::Left,
            MouseButton::Right => Button::Right,
            MouseButton::Middle => Button::Middle,
            _ => return Err(InputError::PermissionDenied),
        };
        self.0
            .button(
                b,
                if s == ButtonState::Pressed {
                    Direction::Press
                } else {
                    Direction::Release
                },
            )
            .map_err(fail)
    }
    fn inject_key(
        &mut self,
        code: u32,
        _: KeyMode,
        state: KeyState,
    ) -> std::result::Result<(), InputError> {
        let d = if state == KeyState::Down {
            Direction::Press
        } else {
            Direction::Release
        };
        if let Some(scan) = scan_code(code) {
            return self.0.raw(scan, d).map_err(fail);
        }
        let key = match code {
            40 => Key::Return,
            41 => Key::Escape,
            42 => Key::Backspace,
            43 => Key::Tab,
            44 => Key::Space,
            58 => Key::F1,
            59 => Key::F2,
            60 => Key::F3,
            61 => Key::F4,
            62 => Key::F5,
            63 => Key::F6,
            64 => Key::F7,
            65 => Key::F8,
            66 => Key::F9,
            67 => Key::F10,
            68 => Key::F11,
            69 => Key::F12,
            74 => Key::Home,
            75 => Key::PageUp,
            76 => Key::Delete,
            77 => Key::End,
            78 => Key::PageDown,
            79 => Key::RightArrow,
            80 => Key::LeftArrow,
            81 => Key::DownArrow,
            82 => Key::UpArrow,
            224 => Key::LControl,
            225 => Key::Shift,
            226 => Key::Alt,
            227 => Key::Meta,
            228 => Key::RControl,
            229 => Key::RShift,
            #[cfg(windows)]
            230 => Key::RMenu,
            #[cfg(windows)]
            231 => Key::RWin,
            #[cfg(target_os = "macos")]
            230 => Key::ROption,
            #[cfg(target_os = "macos")]
            231 => Key::RCommand,
            _ => return Err(InputError::PermissionDenied),
        };
        self.0.key(key, d).map_err(fail)
    }
    fn inject_text_sequence(&mut self, text: &str) -> std::result::Result<(), InputError> {
        if text.len() > 4096 || text.chars().any(char::is_control) {
            return Err(InputError::PermissionDenied);
        }
        self.0.text(text).map_err(fail)
    }
}
// USB HID keyboard page, printable positions only. Never accept raw OS keycodes.
fn scan_code(hid: u32) -> Option<u16> {
    #[cfg(windows)]
    let codes = [
        30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17,
        45, 21, 44, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 26, 27, 43, 39, 40, 41, 51, 52, 53,
    ];
    #[cfg(target_os = "macos")]
    let codes = [
        0, 11, 8, 2, 14, 3, 5, 4, 34, 38, 40, 37, 46, 45, 31, 35, 12, 15, 1, 17, 32, 9, 13, 7, 16,
        6, 18, 19, 20, 21, 23, 22, 26, 28, 25, 29, 27, 24, 33, 30, 42, 41, 39, 50, 43, 47, 44,
    ];
    let offset = match hid {
        4..=39 => hid - 4,
        45..=49 => hid - 9,
        51..=56 => hid - 10,
        _ => return None,
    };
    codes.get(offset as usize).copied()
}
pub fn encode_bgra(width: usize, height: usize, stride: usize, bgra: &[u8]) -> Result<Vec<u8>> {
    if width == 0
        || height == 0
        || width > 16384
        || height > 16384
        || stride < width * 4
        || stride.checked_mul(height).is_none_or(|n| n > bgra.len())
    {
        return Err("unsupported screen".into());
    }
    let step = width.div_ceil(1440).max(height.div_ceil(1080));
    let mut rgb = Vec::with_capacity(width.div_ceil(step) * height.div_ceil(step) * 3);
    for row in bgra.chunks_exact(stride).take(height).step_by(step) {
        for px in row.chunks_exact(4).take(width).step_by(step) {
            rgb.extend_from_slice(&[px[2], px[1], px[0]]);
        }
    }
    let mut data = Vec::new();
    Encoder::new(&mut data, 68).encode(
        &rgb,
        width.div_ceil(step) as u16,
        height.div_ceil(step) as u16,
        ColorType::Rgb,
    )?;
    Ok(data)
}
