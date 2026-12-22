//! Telepane Input: cross-OS input injection traits and a desktop-context-safe
//! dispatcher that ensures desktop attachment before every input event, clamps
//! normalized pointer coordinates safely, and releases stuck modifiers on disconnect.

use std::collections::BTreeSet;
use std::fmt;

use telepane_proto::{ButtonState, ControlMessage, DesktopContext, DisplayDescriptor};
use telepane_proto::{KeyMode, KeyState, MouseButton};
use thiserror::Error;

/// Clamped absolute pixel coordinates on a target display surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DisplayPoint {
    pub x: u32,
    pub y: u32,
}

/// Errors raised during desktop context preparation or input injection.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InputError {
    #[error("permission denied for input injection")]
    PermissionDenied,
    #[error("failed to attach to active desktop context: {0}")]
    DesktopSwitchFailed(String),
    #[error("invalid display dimensions: {width}x{height}")]
    InvalidDisplayBounds { width: u32, height: u32 },
    #[error("input coordinates must be finite")]
    NonFiniteCoordinate,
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
}

/// Clamps normalized coordinates `[0.0, 1.0]` into display pixel bounds `[0, width - 1]`
/// and `[0, height - 1]` without integer overflow.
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
/// injection call, clamps pointer coordinates, and releases held keys on disconnect.
pub struct SafeInputDispatcher<G, I> {
    guard: G,
    injector: I,
    pressed_keys: BTreeSet<(u32, KeyMode)>,
    pressed_modifiers: BTreeSet<(u32, KeyMode)>,
    pressed_buttons: BTreeSet<MouseButton>,
    last_context: Option<DesktopContext>,
}

impl<G, I> fmt::Debug for SafeInputDispatcher<G, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeInputDispatcher")
            .field("pressed_key_count", &self.pressed_keys.len())
            .field("pressed_modifier_count", &self.pressed_modifiers.len())
            .field("pressed_button_count", &self.pressed_buttons.len())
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

    /// Returns `true` if any key, modifier, or mouse button is currently tracked as held.
    pub fn has_pressed_state(&self) -> bool {
        !self.pressed_keys.is_empty()
            || !self.pressed_modifiers.is_empty()
            || !self.pressed_buttons.is_empty()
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
    pub fn dispatch_key(
        &mut self,
        code: u32,
        mode: KeyMode,
        state: KeyState,
        is_modifier: bool,
    ) -> Result<(), InputError> {
        self.prepare_desktop()?;
        self.injector.inject_key(code, mode, state)?;
        let target = if is_modifier {
            &mut self.pressed_modifiers
        } else {
            &mut self.pressed_keys
        };
        match state {
            KeyState::Down => {
                target.insert((code, mode));
            }
            KeyState::Up => {
                target.remove(&(code, mode));
            }
        }
        Ok(())
    }

    /// Ensures the active desktop and injects a text sequence.
    pub fn dispatch_text_sequence(&mut self, text: &str) -> Result<(), InputError> {
        self.prepare_desktop()?;
        self.injector.inject_text_sequence(text)
    }

    /// Routes a protocol [`ControlMessage`] through the desktop-guarded dispatcher.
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
                let target = DisplayDescriptor {
                    id: *display_id,
                    ..*active_display
                };
                self.dispatch_pointer_move(&target, *x_norm, *y_norm)?;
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
            ControlMessage::SessionClose { .. } => self.on_disconnect(),
            ControlMessage::ClipboardText { .. }
            | ControlMessage::DisplaySwitch { .. }
            | ControlMessage::KeepAlive { .. } => Ok(()),
        }
    }

    /// Releases all tracked keys, mouse buttons, and modifiers when a session ends.
    pub fn on_disconnect(&mut self) -> Result<(), InputError> {
        if !self.has_pressed_state() {
            return Ok(());
        }
        self.prepare_desktop()?;

        let mut first_err: Option<InputError> = None;

        let stuck_keys: Vec<(u32, KeyMode)> = self.pressed_keys.iter().copied().collect();
        self.pressed_keys.clear();
        for (code, mode) in stuck_keys {
            if let Err(err) = self.injector.inject_key(code, mode, KeyState::Up) {
                first_err = first_err.or(Some(err));
            }
        }

        let stuck_buttons: Vec<MouseButton> = self.pressed_buttons.iter().copied().collect();
        self.pressed_buttons.clear();
        let released = ButtonState::Released;
        for button in stuck_buttons {
            if let Err(err) = self.injector.inject_pointer_button(button, released) {
                first_err = first_err.or(Some(err));
            }
        }

        if !self.pressed_modifiers.is_empty() {
            self.pressed_modifiers.clear();
            if let Err(err) = self.injector.release_all_modifiers() {
                first_err = first_err.or(Some(err));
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
        PointerMove { display_id: u32, x: u32, y: u32 },
        PointerButton(MouseButton, ButtonState),
        PointerScroll,
        Key(u32, KeyMode, KeyState),
        TextSequence(String),
        ReleaseAllModifiers,
    }

    struct MockGuard {
        context: DesktopContext,
        fail_next: bool,
        log: Rc<RefCell<Vec<EventRecord>>>,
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

    struct MockInjector {
        log: Rc<RefCell<Vec<EventRecord>>>,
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
            let ev = EventRecord::ReleaseAllModifiers;
            self.log.borrow_mut().push(ev);
            Ok(())
        }
    }

    fn make_dispatcher(
        context: DesktopContext,
    ) -> (
        SafeInputDispatcher<MockGuard, MockInjector>,
        Rc<RefCell<Vec<EventRecord>>>,
    ) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let guard = MockGuard {
            context,
            fail_next: false,
            log: Rc::clone(&log),
        };
        let inj_log = Rc::clone(&log);
        let injector = MockInjector { log: inj_log };
        (SafeInputDispatcher::new(guard, injector), log)
    }

    fn sample_display() -> DisplayDescriptor {
        DisplayDescriptor {
            id: 0,
            width: 1920,
            height: 1080,
            scale_factor: 1.0,
            is_primary: true,
        }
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
        let inj_log = Rc::clone(&log);
        let injector = MockInjector { log: inj_log };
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
}
