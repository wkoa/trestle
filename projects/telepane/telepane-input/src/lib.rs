//! Telepane Input: cross-OS input injection traits and a desktop-context-safe
//! dispatcher that enforces desktop attachment before every input event, clamps
//! normalized pointer coordinates safely, caps concurrently held keys, and
//! guarantees partial-failure-resilient stuck-key cleanup on disconnect.
//!
//! # Example
//!
//! ```
//! use telepane_input::{
//!     DesktopContextGuard, InputError, InputInjector, SafeInputDispatcher,
//! };
//! use telepane_proto::{
//!     ButtonState, DesktopContext, DisplayDescriptor, KeyMode, KeyState, MouseButton,
//! };
//!
//! struct AlwaysUserDesktop;
//! impl DesktopContextGuard for AlwaysUserDesktop {
//!     fn ensure_active_desktop(&mut self) -> Result<DesktopContext, InputError> {
//!         Ok(DesktopContext::UserDesktop)
//!     }
//! }
//!
//! struct NoopInjector;
//! impl InputInjector for NoopInjector {
//!     fn inject_pointer_move(&mut self, _: u32, _: u32, _: u32) -> Result<(), InputError> {
//!         Ok(())
//!     }
//!     fn inject_pointer_button(&mut self, _: MouseButton, _: ButtonState) -> Result<(), InputError> {
//!         Ok(())
//!     }
//!     fn inject_key(&mut self, _: u32, _: KeyMode, _: KeyState) -> Result<(), InputError> {
//!         Ok(())
//!     }
//!     fn inject_text_sequence(&mut self, _: &str) -> Result<(), InputError> {
//!         Ok(())
//!     }
//!     fn release_all_modifiers(&mut self) -> Result<(), InputError> {
//!         Ok(())
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut dispatcher = SafeInputDispatcher::new(AlwaysUserDesktop, NoopInjector);
//! let display = DisplayDescriptor::new(0, 1920, 1080, 1.0, true);
//! let point = dispatcher.dispatch_pointer_move(&display, 0.5, 0.5)?;
//! assert_eq!((point.x, point.y), (960, 540));
//! dispatcher.dispatch_key(0x2A, KeyMode::ScancodeMap, KeyState::Down, true)?;
//! assert!(dispatcher.has_pressed_state());
//! dispatcher.on_disconnect()?;
//! assert!(!dispatcher.has_pressed_state());
//! # Ok(())
//! # }
//! ```

pub mod keyboard;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use telepane_proto::{
    ButtonState, ControlMessage, DesktopContext, DisplayDescriptor, KeyMode, KeyState, MouseButton,
    SystemActionKind, TouchPhase,
};
use thiserror::Error;

/// Maximum number of distinct keys and modifiers tracked as held simultaneously.
///
/// Prevents unbounded memory growth if a buggy or malicious controller floods
/// distinct key-down events without corresponding key-up releases.
pub const MAX_CONCURRENT_PRESSED_KEYS: usize = 256;

/// Maximum number of distinct touch pointers tracked as active simultaneously.
///
/// Prevents unbounded state growth from synthetic or malformed multi-touch floods.
pub const MAX_CONCURRENT_TOUCH_POINTERS: usize = 16;

/// Clamped absolute pixel coordinates on a target display surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DisplayPoint {
    /// Horizontal pixel coordinate in `0..width`.
    pub x: u32,
    /// Vertical pixel coordinate in `0..height`.
    pub y: u32,
}

/// Errors raised during desktop context preparation, validation, or input injection.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InputError {
    /// OS denied input injection privileges.
    #[error("permission denied for input injection")]
    PermissionDenied,
    /// Attaching the injection thread to the active desktop failed.
    #[error("failed to attach to active desktop context: {0}")]
    DesktopSwitchFailed(String),
    /// Display descriptor reported zero width or zero height.
    #[error("invalid display dimensions: {width}x{height}")]
    InvalidDisplayBounds {
        /// Reported width in pixels.
        width: u32,
        /// Reported height in pixels.
        height: u32,
    },
    /// Pointer coordinate or scroll delta was NaN or infinite.
    #[error("input coordinates must be finite")]
    NonFiniteCoordinate,
    /// Pointer or touch event targeted a different display ID than the supplied descriptor.
    #[error("input event targeted display {got}, but active display descriptor is {expected}")]
    DisplayMismatch {
        /// Identifier of the supplied active display descriptor.
        expected: u32,
        /// Display identifier requested by the incoming event.
        got: u32,
    },
    /// Concurrently held keys exceeded [`MAX_CONCURRENT_PRESSED_KEYS`].
    #[error("too many concurrently pressed keys (maximum {max})")]
    TooManyPressedKeys {
        /// Configured cap on concurrently held keys.
        max: usize,
    },
    /// Concurrently active touch pointers exceeded [`MAX_CONCURRENT_TOUCH_POINTERS`].
    #[error("too many concurrently active touch pointers (maximum {max})")]
    TooManyTouchPointers {
        /// Configured cap on concurrently active touch pointers.
        max: usize,
    },
    /// Touch contact pressure was non-finite or outside `[0.0, 1.0]`.
    #[error("invalid touch pressure: {0}")]
    InvalidPressure(String),
    /// Catch-all backend-specific injection failure.
    #[error("input injection backend error: {0}")]
    Backend(String),
}

/// Guard responsible for attaching the injection thread to the active OS desktop
/// and refreshing keyboard layout state before any synthetic input is emitted.
pub trait DesktopContextGuard {
    /// Ensures the active desktop (standard user desktop or elevated secure desktop)
    /// is attached and its keyboard layout state is current.
    fn ensure_active_desktop(&mut self) -> Result<DesktopContext, InputError>;
}

/// Platform-agnostic low-level input injection backend.
pub trait InputInjector {
    /// Moves the pointer to absolute pixel coordinates `(x, y)` on `display_id`.
    fn inject_pointer_move(&mut self, display_id: u32, x: u32, y: u32) -> Result<(), InputError>;

    /// Emits a pointer button press or release.
    fn inject_pointer_button(
        &mut self,
        button: MouseButton,
        state: ButtonState,
    ) -> Result<(), InputError>;

    /// Emits a pointer scroll delta. Backends that do not support scrolling may keep the default.
    fn inject_pointer_scroll(&mut self, _delta_x: f32, _delta_y: f32) -> Result<(), InputError> {
        Ok(())
    }

    /// Emits a single keyboard key down or up event.
    fn inject_key(&mut self, code: u32, mode: KeyMode, state: KeyState) -> Result<(), InputError>;

    /// Emits a Unicode text sequence using the active desktop keyboard context.
    fn inject_text_sequence(&mut self, text: &str) -> Result<(), InputError>;

    /// Releases all modifier keys on the host OS to recover from abrupt disconnects.
    fn release_all_modifiers(&mut self) -> Result<(), InputError>;

    /// Emits a multi-touch contact event at absolute pixel coordinates `(x, y)` on `display_id`.
    ///
    /// Desktop-only injectors that do not support touch events may keep this default no-op.
    fn inject_touch(
        &mut self,
        _display_id: u32,
        _pointer_id: u32,
        _phase: TouchPhase,
        _x: u32,
        _y: u32,
        _pressure: f32,
    ) -> Result<(), InputError> {
        Ok(())
    }

    /// Triggers a high-level system or hardware navigation action (such as Android Home/Back).
    ///
    /// Desktop-only injectors may keep this default no-op.
    fn inject_system_action(&mut self, _action: SystemActionKind) -> Result<(), InputError> {
        Ok(())
    }
}

/// Clamps normalized coordinates `[0.0, 1.0]` into display pixel bounds `[0, width - 1]`
/// and `[0, height - 1]` without integer overflow.
///
/// # Examples
///
/// ```
/// use telepane_input::{clamp_normalized_point, DisplayPoint, InputError};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let clamped = clamp_normalized_point(-0.25, 1.5, 1920, 1080)?;
/// assert_eq!(clamped, DisplayPoint { x: 0, y: 1079 });
///
/// assert_eq!(
///     clamp_normalized_point(f64::NAN, 0.5, 1920, 1080),
///     Err(InputError::NonFiniteCoordinate)
/// );
/// # Ok(())
/// # }
/// ```
pub fn clamp_normalized_point(
    x_norm: f64,
    y_norm: f64,
    width: u32,
    height: u32,
) -> Result<DisplayPoint, InputError> {
    if width == 0 || height == 0 {
        return Err(InputError::InvalidDisplayBounds { width, height });
    }
    if !x_norm.is_finite() || !y_norm.is_finite() {
        return Err(InputError::NonFiniteCoordinate);
    }
    let nx = x_norm.clamp(0.0, 1.0);
    let ny = y_norm.clamp(0.0, 1.0);
    let max_x = width - 1;
    let max_y = height - 1;
    let max_x_f = f64::from(max_x);
    let max_y_f = f64::from(max_y);
    let px = (nx * max_x_f).round().clamp(0.0, max_x_f);
    let py = (ny * max_y_f).round().clamp(0.0, max_y_f);
    let x = (px as u32).min(max_x);
    let y = (py as u32).min(max_y);
    Ok(DisplayPoint { x, y })
}

/// Safe input coordinator that enforces desktop context switching before every
/// injection call, clamps pointer and touch coordinates, caps held key and touch
/// state, and releases or cancels tracked held inputs on disconnect with
/// partial-failure recovery.
pub struct SafeInputDispatcher<G, I> {
    guard: G,
    injector: I,
    pressed_keys: BTreeSet<(u32, KeyMode)>,
    pressed_modifiers: BTreeSet<(u32, KeyMode)>,
    pressed_buttons: BTreeSet<MouseButton>,
    active_touches: BTreeMap<u32, (u32, u32, u32)>,
    last_context: Option<DesktopContext>,
}

impl<G, I> fmt::Debug for SafeInputDispatcher<G, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeInputDispatcher")
            .field("pressed_key_count", &self.pressed_keys.len())
            .field("pressed_modifier_count", &self.pressed_modifiers.len())
            .field("pressed_button_count", &self.pressed_buttons.len())
            .field("active_touch_count", &self.active_touches.len())
            .field("last_context", &self.last_context)
            .finish_non_exhaustive()
    }
}

impl<G, I> SafeInputDispatcher<G, I>
where
    G: DesktopContextGuard,
    I: InputInjector,
{
    /// Creates a new dispatcher wrapping `guard` and `injector`.
    pub fn new(guard: G, injector: I) -> Self {
        Self {
            guard,
            injector,
            pressed_keys: BTreeSet::new(),
            pressed_modifiers: BTreeSet::new(),
            pressed_buttons: BTreeSet::new(),
            active_touches: BTreeMap::new(),
            last_context: None,
        }
    }

    /// Returns the most recently observed [`DesktopContext`], if any input has run.
    pub fn last_context(&self) -> Option<DesktopContext> {
        self.last_context
    }

    /// Number of non-modifier keys currently tracked as pressed.
    pub fn pressed_key_count(&self) -> usize {
        self.pressed_keys.len()
    }

    /// Number of modifier keys currently tracked as pressed.
    pub fn pressed_modifier_count(&self) -> usize {
        self.pressed_modifiers.len()
    }

    /// Number of mouse buttons currently tracked as pressed.
    pub fn pressed_button_count(&self) -> usize {
        self.pressed_buttons.len()
    }

    /// Number of active multi-touch pointers currently tracked as down.
    pub fn active_touch_count(&self) -> usize {
        self.active_touches.len()
    }

    /// Returns `true` if any key, modifier, mouse button, or touch pointer is currently tracked as active.
    pub fn has_pressed_state(&self) -> bool {
        !self.pressed_keys.is_empty()
            || !self.pressed_modifiers.is_empty()
            || !self.pressed_buttons.is_empty()
            || !self.active_touches.is_empty()
    }

    /// Borrows the underlying desktop context guard.
    pub fn guard(&self) -> &G {
        &self.guard
    }

    /// Borrows the underlying input injector.
    pub fn injector(&self) -> &I {
        &self.injector
    }

    /// Consumes the dispatcher and returns its inner `(guard, injector)`.
    pub fn into_inner(self) -> (G, I) {
        (self.guard, self.injector)
    }

    fn prepare_desktop(&mut self) -> Result<DesktopContext, InputError> {
        let ctx = self.guard.ensure_active_desktop()?;
        self.last_context = Some(ctx);
        Ok(ctx)
    }

    /// Clamps `(x_norm, y_norm)` to `display` bounds, ensures the active desktop,
    /// and injects a pointer move event.
    pub fn dispatch_pointer_move(
        &mut self,
        display: &DisplayDescriptor,
        x_norm: f64,
        y_norm: f64,
    ) -> Result<DisplayPoint, InputError> {
        let point = clamp_normalized_point(x_norm, y_norm, display.width, display.height)?;
        self.prepare_desktop()?;
        let id = display.id;
        let DisplayPoint { x, y } = point;
        self.injector.inject_pointer_move(id, x, y)?;
        Ok(point)
    }

    /// Ensures the active desktop and injects a pointer button transition.
    pub fn dispatch_pointer_button(
        &mut self,
        button: MouseButton,
        state: ButtonState,
    ) -> Result<(), InputError> {
        self.prepare_desktop()?;
        self.injector.inject_pointer_button(button, state)?;
        match state {
            ButtonState::Pressed => {
                self.pressed_buttons.insert(button);
            }
            ButtonState::Released => {
                self.pressed_buttons.remove(&button);
            }
        }
        Ok(())
    }

    /// Validates scroll deltas, ensures the active desktop, and injects a scroll event.
    pub fn dispatch_pointer_scroll(
        &mut self,
        delta_x: f32,
        delta_y: f32,
    ) -> Result<(), InputError> {
        if !delta_x.is_finite() || !delta_y.is_finite() {
            return Err(InputError::NonFiniteCoordinate);
        }
        self.prepare_desktop()?;
        self.injector.inject_pointer_scroll(delta_x, delta_y)
    }

    /// Ensures the active desktop, injects a key event, and updates pressed key tracking.
    ///
    /// - Rejects new [`KeyState::Down`] presses that would exceed
    ///   [`MAX_CONCURRENT_PRESSED_KEYS`] before invoking the desktop guard or injector.
    /// - On [`KeyState::Up`], removes `(code, mode)` from both regular and modifier
    ///   tracking sets so a controller toggling `is_modifier` between down and up can
    ///   never leave a phantom stuck modifier behind.
    pub fn dispatch_key(
        &mut self,
        code: u32,
        mode: KeyMode,
        state: KeyState,
        is_modifier: bool,
    ) -> Result<(), InputError> {
        let key = (code, mode);
        if state == KeyState::Down {
            let already_held =
                self.pressed_keys.contains(&key) || self.pressed_modifiers.contains(&key);
            let total_held = self.pressed_keys.len() + self.pressed_modifiers.len();
            if !already_held && total_held >= MAX_CONCURRENT_PRESSED_KEYS {
                return Err(InputError::TooManyPressedKeys {
                    max: MAX_CONCURRENT_PRESSED_KEYS,
                });
            }
        }
        self.prepare_desktop()?;
        self.injector.inject_key(code, mode, state)?;
        match state {
            KeyState::Down => {
                if is_modifier {
                    self.pressed_keys.remove(&key);
                    self.pressed_modifiers.insert(key);
                } else {
                    self.pressed_modifiers.remove(&key);
                    self.pressed_keys.insert(key);
                }
            }
            KeyState::Up => {
                self.pressed_keys.remove(&key);
                self.pressed_modifiers.remove(&key);
            }
        }
        Ok(())
    }

    /// Ensures the active desktop and injects a text sequence.
    pub fn dispatch_text_sequence(&mut self, text: &str) -> Result<(), InputError> {
        self.prepare_desktop()?;
        self.injector.inject_text_sequence(text)
    }

    /// Validates pressure and coordinates, enforces [`MAX_CONCURRENT_TOUCH_POINTERS`],
    /// ensures the active desktop, injects a touch event, and updates active touch tracking.
    pub fn dispatch_touch(
        &mut self,
        display: &DisplayDescriptor,
        pointer_id: u32,
        phase: TouchPhase,
        x_norm: f64,
        y_norm: f64,
        pressure: f32,
    ) -> Result<DisplayPoint, InputError> {
        if !pressure.is_finite() || !(0.0..=1.0).contains(&pressure) {
            return Err(InputError::InvalidPressure(format!(
                "{pressure} (must be finite and in [0.0, 1.0])"
            )));
        }
        let point = clamp_normalized_point(x_norm, y_norm, display.width, display.height)?;
        if matches!(phase, TouchPhase::Down | TouchPhase::Move)
            && !self.active_touches.contains_key(&pointer_id)
            && self.active_touches.len() >= MAX_CONCURRENT_TOUCH_POINTERS
        {
            return Err(InputError::TooManyTouchPointers {
                max: MAX_CONCURRENT_TOUCH_POINTERS,
            });
        }
        self.prepare_desktop()?;
        self.injector
            .inject_touch(display.id, pointer_id, phase, point.x, point.y, pressure)?;
        match phase {
            TouchPhase::Down | TouchPhase::Move => {
                self.active_touches
                    .insert(pointer_id, (display.id, point.x, point.y));
            }
            TouchPhase::Up | TouchPhase::Cancel => {
                self.active_touches.remove(&pointer_id);
            }
        }
        Ok(point)
    }

    /// Ensures the active desktop and triggers a high-level system or hardware action.
    pub fn dispatch_system_action(&mut self, action: SystemActionKind) -> Result<(), InputError> {
        self.prepare_desktop()?;
        self.injector.inject_system_action(action)
    }

    /// Routes a protocol [`ControlMessage`] through the desktop-guarded dispatcher.
    ///
    /// Returns [`InputError::DisplayMismatch`] if a [`ControlMessage::PointerMove`]
    /// or [`ControlMessage::TouchEvent`] targets a display ID different from
    /// `active_display.id`, preventing silent clamping against another monitor's resolution.
    pub fn dispatch_control_message(
        &mut self,
        message: &ControlMessage,
        active_display: &DisplayDescriptor,
    ) -> Result<(), InputError> {
        match message {
            ControlMessage::PointerMove {
                display_id,
                x_norm,
                y_norm,
            } => {
                if *display_id != active_display.id {
                    return Err(InputError::DisplayMismatch {
                        expected: active_display.id,
                        got: *display_id,
                    });
                }
                self.dispatch_pointer_move(active_display, *x_norm, *y_norm)?;
                Ok(())
            }
            ControlMessage::PointerButton { button, state } => {
                self.dispatch_pointer_button(*button, *state)
            }
            ControlMessage::PointerScroll { delta_x, delta_y } => {
                self.dispatch_pointer_scroll(*delta_x, *delta_y)
            }
            ControlMessage::KeyEvent {
                code,
                mode,
                state,
                is_modifier,
            } => self.dispatch_key(*code, *mode, *state, *is_modifier),
            ControlMessage::TextSequence { text } => self.dispatch_text_sequence(text),
            ControlMessage::TouchEvent {
                display_id,
                pointer_id,
                phase,
                x_norm,
                y_norm,
                pressure,
            } => {
                if *display_id != active_display.id {
                    return Err(InputError::DisplayMismatch {
                        expected: active_display.id,
                        got: *display_id,
                    });
                }
                self.dispatch_touch(
                    active_display,
                    *pointer_id,
                    *phase,
                    *x_norm,
                    *y_norm,
                    *pressure,
                )?;
                Ok(())
            }
            ControlMessage::SystemAction { action } => self.dispatch_system_action(*action),
            ControlMessage::SessionClose { .. } => self.on_disconnect(),
            ControlMessage::ClipboardText { .. }
            | ControlMessage::DisplaySwitch { .. }
            | ControlMessage::KeepAlive { .. }
            | ControlMessage::KeepAliveAck { .. }
            | ControlMessage::ConsentApproved
            | ControlMessage::ConsentRejected { .. } => Ok(()),
        }
    }

    /// Releases all tracked keys, mouse buttons, modifiers, and active touch pointers
    /// when a session ends.
    ///
    /// Each tracked item is removed only after its corresponding OS release or
    /// [`TouchPhase::Cancel`] call succeeds. If the host transiently rejects one or
    /// more releases, `on_disconnect()` returns the first error while keeping failed
    /// items tracked so retrying `on_disconnect()` finishes cleanup accurately.
    pub fn on_disconnect(&mut self) -> Result<(), InputError> {
        if !self.has_pressed_state() {
            return Ok(());
        }
        self.prepare_desktop()?;

        let mut first_err: Option<InputError> = None;

        let stuck_keys: Vec<(u32, KeyMode)> = self.pressed_keys.iter().copied().collect();
        for (code, mode) in stuck_keys {
            match self.injector.inject_key(code, mode, KeyState::Up) {
                Ok(()) => {
                    self.pressed_keys.remove(&(code, mode));
                }
                Err(err) => {
                    first_err = first_err.or(Some(err));
                }
            }
        }

        let stuck_buttons: Vec<MouseButton> = self.pressed_buttons.iter().copied().collect();
        let released = ButtonState::Released;
        for button in stuck_buttons {
            match self.injector.inject_pointer_button(button, released) {
                Ok(()) => {
                    self.pressed_buttons.remove(&button);
                }
                Err(err) => {
                    first_err = first_err.or(Some(err));
                }
            }
        }

        if !self.pressed_modifiers.is_empty() {
            match self.injector.release_all_modifiers() {
                Ok(()) => {
                    self.pressed_modifiers.clear();
                }
                Err(err) => {
                    first_err = first_err.or(Some(err));
                }
            }
        }

        let stuck_touches: Vec<(u32, (u32, u32, u32))> = self
            .active_touches
            .iter()
            .map(|(&pointer_id, &coords)| (pointer_id, coords))
            .collect();
        for (pointer_id, (display_id, x, y)) in stuck_touches {
            match self
                .injector
                .inject_touch(display_id, pointer_id, TouchPhase::Cancel, x, y, 0.0)
            {
                Ok(()) => {
                    self.active_touches.remove(&pointer_id);
                }
                Err(err) => {
                    first_err = first_err.or(Some(err));
                }
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum EventRecord {
        EnsureDesktop(DesktopContext),
        PointerMove {
            display_id: u32,
            x: u32,
            y: u32,
        },
        PointerButton(MouseButton, ButtonState),
        PointerScroll,
        Key(u32, KeyMode, KeyState),
        TextSequence(String),
        ReleaseAllModifiers,
        Touch {
            display_id: u32,
            pointer_id: u32,
            phase: TouchPhase,
            x: u32,
            y: u32,
        },
        SystemAction(SystemActionKind),
    }

    type EventLog = Rc<RefCell<Vec<EventRecord>>>;
    type FaultHandle = Rc<RefCell<FaultState>>;

    struct MockGuard {
        context: DesktopContext,
        fail_next: bool,
        log: EventLog,
    }

    impl DesktopContextGuard for MockGuard {
        fn ensure_active_desktop(&mut self) -> Result<DesktopContext, InputError> {
            if self.fail_next {
                self.fail_next = false;
                let msg = "switch refused".to_string();
                return Err(InputError::DesktopSwitchFailed(msg));
            }
            let ev = EventRecord::EnsureDesktop(self.context);
            self.log.borrow_mut().push(ev);
            Ok(self.context)
        }
    }

    #[derive(Default)]
    struct FaultState {
        fail_key_up: BTreeSet<u32>,
        fail_button_release: BTreeSet<MouseButton>,
        fail_release_modifiers: bool,
        fail_touch_cancel: BTreeSet<u32>,
    }

    struct MockInjector {
        log: EventLog,
        faults: FaultHandle,
    }

    impl InputInjector for MockInjector {
        fn inject_pointer_move(
            &mut self,
            display_id: u32,
            x: u32,
            y: u32,
        ) -> Result<(), InputError> {
            let ev = EventRecord::PointerMove { display_id, x, y };
            self.log.borrow_mut().push(ev);
            Ok(())
        }

        fn inject_pointer_button(
            &mut self,
            button: MouseButton,
            state: ButtonState,
        ) -> Result<(), InputError> {
            if state == ButtonState::Released
                && self.faults.borrow_mut().fail_button_release.remove(&button)
            {
                return Err(InputError::Backend(format!(
                    "transient button release failure for {button:?}"
                )));
            }
            let ev = EventRecord::PointerButton(button, state);
            self.log.borrow_mut().push(ev);
            Ok(())
        }

        fn inject_pointer_scroll(
            &mut self,
            _delta_x: f32,
            _delta_y: f32,
        ) -> Result<(), InputError> {
            self.log.borrow_mut().push(EventRecord::PointerScroll);
            Ok(())
        }

        fn inject_key(
            &mut self,
            code: u32,
            mode: KeyMode,
            state: KeyState,
        ) -> Result<(), InputError> {
            if state == KeyState::Up && self.faults.borrow_mut().fail_key_up.remove(&code) {
                return Err(InputError::Backend(format!(
                    "transient key release failure for 0x{code:02x}"
                )));
            }
            let ev = EventRecord::Key(code, mode, state);
            self.log.borrow_mut().push(ev);
            Ok(())
        }

        fn inject_text_sequence(&mut self, text: &str) -> Result<(), InputError> {
            let ev = EventRecord::TextSequence(text.to_string());
            self.log.borrow_mut().push(ev);
            Ok(())
        }

        fn release_all_modifiers(&mut self) -> Result<(), InputError> {
            let mut faults = self.faults.borrow_mut();
            if faults.fail_release_modifiers {
                faults.fail_release_modifiers = false;
                return Err(InputError::Backend(
                    "transient modifier release failure".into(),
                ));
            }
            drop(faults);
            let ev = EventRecord::ReleaseAllModifiers;
            self.log.borrow_mut().push(ev);
            Ok(())
        }

        fn inject_touch(
            &mut self,
            display_id: u32,
            pointer_id: u32,
            phase: TouchPhase,
            x: u32,
            y: u32,
            _pressure: f32,
        ) -> Result<(), InputError> {
            if phase == TouchPhase::Cancel
                && self
                    .faults
                    .borrow_mut()
                    .fail_touch_cancel
                    .remove(&pointer_id)
            {
                return Err(InputError::Backend(format!(
                    "transient touch cancel failure for pointer {pointer_id}"
                )));
            }
            self.log.borrow_mut().push(EventRecord::Touch {
                display_id,
                pointer_id,
                phase,
                x,
                y,
            });
            Ok(())
        }

        fn inject_system_action(&mut self, action: SystemActionKind) -> Result<(), InputError> {
            self.log
                .borrow_mut()
                .push(EventRecord::SystemAction(action));
            Ok(())
        }
    }

    fn make_dispatcher_with_faults(
        context: DesktopContext,
    ) -> (
        SafeInputDispatcher<MockGuard, MockInjector>,
        EventLog,
        FaultHandle,
    ) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let faults = Rc::new(RefCell::new(FaultState::default()));
        let guard = MockGuard {
            context,
            fail_next: false,
            log: Rc::clone(&log),
        };
        let injector = MockInjector {
            log: Rc::clone(&log),
            faults: Rc::clone(&faults),
        };
        (SafeInputDispatcher::new(guard, injector), log, faults)
    }

    fn make_dispatcher(
        context: DesktopContext,
    ) -> (SafeInputDispatcher<MockGuard, MockInjector>, EventLog) {
        let (dispatcher, log, _) = make_dispatcher_with_faults(context);
        (dispatcher, log)
    }

    fn sample_display() -> DisplayDescriptor {
        DisplayDescriptor::new(0, 1920, 1080, 1.0, true)
    }

    #[test]
    fn desktop_switch_always_runs_before_text_sequence_and_input() {
        let (mut dispatcher, log) = make_dispatcher(DesktopContext::SecureDesktop);
        let display = sample_display();

        dispatcher.dispatch_text_sequence("admin-pass").unwrap();
        dispatcher
            .dispatch_key(0x2A, KeyMode::ScancodeMap, KeyState::Down, true)
            .unwrap();
        let moved = dispatcher.dispatch_pointer_move(&display, 0.5, 0.5);
        assert!(moved.is_ok());

        let ctx = dispatcher.last_context();
        assert_eq!(ctx, Some(DesktopContext::SecureDesktop));
        let recorded = log.borrow().clone();
        let expected = vec![
            EventRecord::EnsureDesktop(DesktopContext::SecureDesktop),
            EventRecord::TextSequence("admin-pass".into()),
            EventRecord::EnsureDesktop(DesktopContext::SecureDesktop),
            EventRecord::Key(0x2A, KeyMode::ScancodeMap, KeyState::Down),
            EventRecord::EnsureDesktop(DesktopContext::SecureDesktop),
            EventRecord::PointerMove {
                display_id: 0,
                x: 960,
                y: 540,
            },
        ];
        assert_eq!(recorded, expected);
    }

    #[test]
    fn failed_desktop_guard_blocks_input_injection() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let guard = MockGuard {
            context: DesktopContext::SecureDesktop,
            fail_next: true,
            log: Rc::clone(&log),
        };
        let injector = MockInjector {
            log: Rc::clone(&log),
            faults: Rc::new(RefCell::new(FaultState::default())),
        };
        let mut dispatcher = SafeInputDispatcher::new(guard, injector);

        let err = dispatcher.dispatch_text_sequence("blocked").unwrap_err();
        assert!(matches!(err, InputError::DesktopSwitchFailed(_)));
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn clamp_normalized_point_handles_bounds_and_overflow_safely() {
        let p1 = clamp_normalized_point(-0.5, 1.75, 1920, 1080).unwrap();
        assert_eq!(p1, DisplayPoint { x: 0, y: 1079 });

        let p2 = clamp_normalized_point(0.0, 0.0, 1920, 1080).unwrap();
        assert_eq!(p2, DisplayPoint { x: 0, y: 0 });

        let p3 = clamp_normalized_point(1.0, 1.0, 1920, 1080).unwrap();
        assert_eq!(p3, DisplayPoint { x: 1919, y: 1079 });

        let max_res = clamp_normalized_point(1.0, 1.0, u32::MAX, u32::MAX);
        let expected_max = DisplayPoint {
            x: u32::MAX - 1,
            y: u32::MAX - 1,
        };
        assert_eq!(max_res.unwrap(), expected_max);

        let nan_res = clamp_normalized_point(f64::NAN, 0.5, 1920, 1080);
        let nan_err = nan_res.unwrap_err();
        assert_eq!(nan_err, InputError::NonFiniteCoordinate);

        let inf_res = clamp_normalized_point(0.5, f64::INFINITY, 1920, 1080);
        let inf_err = inf_res.unwrap_err();
        assert_eq!(inf_err, InputError::NonFiniteCoordinate);

        let zero_err = clamp_normalized_point(0.5, 0.5, 0, 1080).unwrap_err();
        let expected_zero = InputError::InvalidDisplayBounds {
            width: 0,
            height: 1080,
        };
        assert_eq!(zero_err, expected_zero);
    }

    #[test]
    fn on_disconnect_releases_stuck_keys_buttons_and_modifiers() {
        let (mut dispatcher, log) = make_dispatcher(DesktopContext::UserDesktop);
        let display = sample_display();

        dispatcher
            .dispatch_key(0x2A, KeyMode::ScancodeMap, KeyState::Down, true)
            .unwrap();
        dispatcher
            .dispatch_key(0x1E, KeyMode::LayoutTranslate, KeyState::Down, false)
            .unwrap();
        dispatcher
            .dispatch_pointer_button(MouseButton::Left, ButtonState::Pressed)
            .unwrap();

        assert_eq!(dispatcher.pressed_modifier_count(), 1);
        assert_eq!(dispatcher.pressed_key_count(), 1);
        assert_eq!(dispatcher.pressed_button_count(), 1);
        assert!(dispatcher.has_pressed_state());

        log.borrow_mut().clear();
        let close_msg = ControlMessage::SessionClose {
            reason: "network drop".into(),
        };
        dispatcher
            .dispatch_control_message(&close_msg, &display)
            .unwrap();

        assert!(!dispatcher.has_pressed_state());
        let expected = vec![
            EventRecord::EnsureDesktop(DesktopContext::UserDesktop),
            EventRecord::Key(0x1E, KeyMode::LayoutTranslate, KeyState::Up),
            EventRecord::PointerButton(MouseButton::Left, ButtonState::Released),
            EventRecord::ReleaseAllModifiers,
        ];
        assert_eq!(*log.borrow(), expected);

        log.borrow_mut().clear();
        dispatcher.on_disconnect().unwrap();
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn key_up_clears_both_regular_and_modifier_sets_despite_flag_toggle() {
        let (mut dispatcher, _) = make_dispatcher(DesktopContext::UserDesktop);

        // Down as modifier, Up mistakenly flagged as non-modifier -> must not stick.
        dispatcher
            .dispatch_key(0x2A, KeyMode::ScancodeMap, KeyState::Down, true)
            .unwrap();
        assert_eq!(dispatcher.pressed_modifier_count(), 1);
        dispatcher
            .dispatch_key(0x2A, KeyMode::ScancodeMap, KeyState::Up, false)
            .unwrap();
        assert_eq!(dispatcher.pressed_modifier_count(), 0);
        assert_eq!(dispatcher.pressed_key_count(), 0);
        assert!(!dispatcher.has_pressed_state());

        // Down as regular key, Up mistakenly flagged as modifier -> must not stick.
        dispatcher
            .dispatch_key(0x1E, KeyMode::LayoutTranslate, KeyState::Down, false)
            .unwrap();
        assert_eq!(dispatcher.pressed_key_count(), 1);
        dispatcher
            .dispatch_key(0x1E, KeyMode::LayoutTranslate, KeyState::Up, true)
            .unwrap();
        assert_eq!(dispatcher.pressed_key_count(), 0);
        assert_eq!(dispatcher.pressed_modifier_count(), 0);
        assert!(!dispatcher.has_pressed_state());
    }

    #[test]
    fn pressed_key_cap_prevents_unbounded_key_down_memory_growth() {
        let (mut dispatcher, log) = make_dispatcher(DesktopContext::UserDesktop);

        for code in 0..u32::try_from(MAX_CONCURRENT_PRESSED_KEYS).unwrap() {
            let is_mod = code % 64 == 0;
            dispatcher
                .dispatch_key(code, KeyMode::ScancodeMap, KeyState::Down, is_mod)
                .unwrap();
        }
        assert_eq!(
            dispatcher.pressed_key_count() + dispatcher.pressed_modifier_count(),
            MAX_CONCURRENT_PRESSED_KEYS
        );

        // Key-repeat of an already held key still succeeds without growing tracked state.
        dispatcher
            .dispatch_key(0, KeyMode::ScancodeMap, KeyState::Down, true)
            .unwrap();

        log.borrow_mut().clear();
        // A new distinct key above the cap must be rejected before touching the OS injector.
        let overflow_err = dispatcher
            .dispatch_key(999, KeyMode::ScancodeMap, KeyState::Down, false)
            .unwrap_err();
        assert_eq!(
            overflow_err,
            InputError::TooManyPressedKeys {
                max: MAX_CONCURRENT_PRESSED_KEYS,
            }
        );
        assert!(log.borrow().is_empty());

        // Releasing one held key opens a slot for a new key press.
        dispatcher
            .dispatch_key(1, KeyMode::ScancodeMap, KeyState::Up, false)
            .unwrap();
        dispatcher
            .dispatch_key(999, KeyMode::ScancodeMap, KeyState::Down, false)
            .unwrap();
    }

    #[test]
    fn on_disconnect_retains_failed_items_so_retry_completes_cleanup() {
        let (mut dispatcher, log, faults) =
            make_dispatcher_with_faults(DesktopContext::UserDesktop);

        dispatcher
            .dispatch_key(0x1E, KeyMode::ScancodeMap, KeyState::Down, false)
            .unwrap();
        dispatcher
            .dispatch_key(0x1F, KeyMode::ScancodeMap, KeyState::Down, false)
            .unwrap();
        dispatcher
            .dispatch_key(0x2A, KeyMode::ScancodeMap, KeyState::Down, true)
            .unwrap();
        dispatcher
            .dispatch_pointer_button(MouseButton::Left, ButtonState::Pressed)
            .unwrap();
        dispatcher
            .dispatch_pointer_button(MouseButton::Right, ButtonState::Pressed)
            .unwrap();

        // Inject transient failures on one key, one mouse button, and modifier release.
        {
            let mut f = faults.borrow_mut();
            f.fail_key_up.insert(0x1F);
            f.fail_button_release.insert(MouseButton::Right);
            f.fail_release_modifiers = true;
        }
        log.borrow_mut().clear();

        let first_attempt = dispatcher.on_disconnect();
        assert!(matches!(first_attempt, Err(InputError::Backend(_))));
        assert!(dispatcher.has_pressed_state());
        assert_eq!(dispatcher.pressed_key_count(), 1);
        assert_eq!(dispatcher.pressed_button_count(), 1);
        assert_eq!(dispatcher.pressed_modifier_count(), 1);

        // Retry should only release the items that previously failed.
        log.borrow_mut().clear();
        dispatcher.on_disconnect().unwrap();
        assert!(!dispatcher.has_pressed_state());
        assert_eq!(
            *log.borrow(),
            vec![
                EventRecord::EnsureDesktop(DesktopContext::UserDesktop),
                EventRecord::Key(0x1F, KeyMode::ScancodeMap, KeyState::Up),
                EventRecord::PointerButton(MouseButton::Right, ButtonState::Released),
                EventRecord::ReleaseAllModifiers,
            ]
        );
    }

    #[test]
    fn dispatch_control_message_rejects_cross_display_pointer_mismatch() {
        let (mut dispatcher, log) = make_dispatcher(DesktopContext::UserDesktop);
        let active_display = sample_display();
        let mismatched = ControlMessage::PointerMove {
            display_id: 2,
            x_norm: 0.5,
            y_norm: 0.5,
        };

        let err = dispatcher
            .dispatch_control_message(&mismatched, &active_display)
            .unwrap_err();
        assert_eq!(
            err,
            InputError::DisplayMismatch {
                expected: 0,
                got: 2,
            }
        );
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn touch_dispatch_validates_pressure_bounds_pointer_cap_and_system_actions() {
        let (mut dispatcher, log) = make_dispatcher(DesktopContext::UserDesktop);
        let display = sample_display();

        // Reject invalid pressures before calling desktop guard or injector.
        for bad_pressure in [-0.1_f32, 1.1, f32::NAN, f32::INFINITY] {
            let err = dispatcher
                .dispatch_touch(&display, 0, TouchPhase::Down, 0.5, 0.5, bad_pressure)
                .unwrap_err();
            assert!(matches!(err, InputError::InvalidPressure(_)));
        }
        assert!(log.borrow().is_empty());

        // Cross-display TouchEvent mismatch rejected before touching guard/injector.
        let mismatch = ControlMessage::TouchEvent {
            display_id: 3,
            pointer_id: 0,
            phase: TouchPhase::Down,
            x_norm: 0.5,
            y_norm: 0.5,
            pressure: 0.5,
        };
        assert_eq!(
            dispatcher
                .dispatch_control_message(&mismatch, &display)
                .unwrap_err(),
            InputError::DisplayMismatch {
                expected: 0,
                got: 3,
            }
        );
        assert!(log.borrow().is_empty());

        // Valid touch lifecycle + system action ensure desktop context first.
        let down_pt = dispatcher
            .dispatch_touch(&display, 1, TouchPhase::Down, 0.5, 0.5, 0.8)
            .unwrap();
        assert_eq!(down_pt, DisplayPoint { x: 960, y: 540 });
        assert_eq!(dispatcher.active_touch_count(), 1);
        assert!(dispatcher.has_pressed_state());

        let move_msg = ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 1,
            phase: TouchPhase::Move,
            x_norm: 1.0,
            y_norm: 0.0,
            pressure: 0.9,
        };
        dispatcher
            .dispatch_control_message(&move_msg, &display)
            .unwrap();
        assert_eq!(dispatcher.active_touch_count(), 1);

        let home = ControlMessage::SystemAction {
            action: SystemActionKind::Home,
        };
        dispatcher
            .dispatch_control_message(&home, &display)
            .unwrap();

        let up_msg = ControlMessage::TouchEvent {
            display_id: 0,
            pointer_id: 1,
            phase: TouchPhase::Up,
            x_norm: 1.0,
            y_norm: 0.0,
            pressure: 0.0,
        };
        dispatcher
            .dispatch_control_message(&up_msg, &display)
            .unwrap();
        assert_eq!(dispatcher.active_touch_count(), 0);
        assert!(!dispatcher.has_pressed_state());

        assert_eq!(
            *log.borrow(),
            vec![
                EventRecord::EnsureDesktop(DesktopContext::UserDesktop),
                EventRecord::Touch {
                    display_id: 0,
                    pointer_id: 1,
                    phase: TouchPhase::Down,
                    x: 960,
                    y: 540,
                },
                EventRecord::EnsureDesktop(DesktopContext::UserDesktop),
                EventRecord::Touch {
                    display_id: 0,
                    pointer_id: 1,
                    phase: TouchPhase::Move,
                    x: 1919,
                    y: 0,
                },
                EventRecord::EnsureDesktop(DesktopContext::UserDesktop),
                EventRecord::SystemAction(SystemActionKind::Home),
                EventRecord::EnsureDesktop(DesktopContext::UserDesktop),
                EventRecord::Touch {
                    display_id: 0,
                    pointer_id: 1,
                    phase: TouchPhase::Up,
                    x: 1919,
                    y: 0,
                },
            ]
        );

        // Enforce MAX_CONCURRENT_TOUCH_POINTERS cap.
        for ptr in 0..u32::try_from(MAX_CONCURRENT_TOUCH_POINTERS).unwrap() {
            dispatcher
                .dispatch_touch(&display, ptr, TouchPhase::Down, 0.25, 0.25, 0.7)
                .unwrap();
        }
        assert_eq!(
            dispatcher.active_touch_count(),
            MAX_CONCURRENT_TOUCH_POINTERS
        );

        // Moving an already active pointer stays within the cap.
        dispatcher
            .dispatch_touch(&display, 0, TouchPhase::Move, 0.75, 0.75, 0.7)
            .unwrap();

        // A new pointer beyond MAX_CONCURRENT_TOUCH_POINTERS is rejected before guard/injector.
        log.borrow_mut().clear();
        let cap_err = dispatcher
            .dispatch_touch(&display, 99, TouchPhase::Down, 0.5, 0.5, 0.5)
            .unwrap_err();
        assert_eq!(
            cap_err,
            InputError::TooManyTouchPointers {
                max: MAX_CONCURRENT_TOUCH_POINTERS,
            }
        );
        assert!(log.borrow().is_empty());

        // Lifting one pointer opens a slot.
        dispatcher
            .dispatch_touch(&display, 0, TouchPhase::Up, 0.75, 0.75, 0.0)
            .unwrap();
        dispatcher
            .dispatch_touch(&display, 99, TouchPhase::Down, 0.5, 0.5, 0.5)
            .unwrap();
    }

    #[test]
    fn on_disconnect_cancels_active_touches_and_retains_failed_cancels_for_retry() {
        let (mut dispatcher, log, faults) =
            make_dispatcher_with_faults(DesktopContext::UserDesktop);
        let display = sample_display();

        dispatcher
            .dispatch_touch(&display, 2, TouchPhase::Down, 0.25, 0.5, 0.8)
            .unwrap();
        dispatcher
            .dispatch_touch(&display, 5, TouchPhase::Down, 0.75, 0.25, 0.9)
            .unwrap();
        assert_eq!(dispatcher.active_touch_count(), 2);
        assert!(dispatcher.has_pressed_state());

        faults.borrow_mut().fail_touch_cancel.insert(5);
        log.borrow_mut().clear();

        // First disconnect cancels pointer 2, fails on pointer 5 and retains it.
        let first = dispatcher.on_disconnect();
        assert!(matches!(first, Err(InputError::Backend(_))));
        assert_eq!(dispatcher.active_touch_count(), 1);
        assert!(dispatcher.has_pressed_state());

        // Retry cancels only pointer 5 at its last known coordinates.
        log.borrow_mut().clear();
        dispatcher.on_disconnect().unwrap();
        assert_eq!(dispatcher.active_touch_count(), 0);
        assert!(!dispatcher.has_pressed_state());
        let expected_pt =
            clamp_normalized_point(0.75, 0.25, display.width, display.height).unwrap();
        assert_eq!(
            *log.borrow(),
            vec![
                EventRecord::EnsureDesktop(DesktopContext::UserDesktop),
                EventRecord::Touch {
                    display_id: 0,
                    pointer_id: 5,
                    phase: TouchPhase::Cancel,
                    x: expected_pt.x,
                    y: expected_pt.y,
                },
            ]
        );
    }
}
