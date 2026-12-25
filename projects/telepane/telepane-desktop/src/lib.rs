//! Attended single-display desktop sharing. Invitations expire in two minutes.
//! Both peers must be on a trusted private network. Consent is required on every connection.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
mod channel;
#[cfg(any(windows, target_os = "macos"))]
mod desktop;
#[cfg(any(windows, target_os = "macos"))]
mod native;
#[cfg(any(windows, target_os = "macos"))]
pub use desktop::{controller, controller_with_peers, host, Invitation};
pub use telepane_proto::{ButtonState, ControlMessage, KeyMode, KeyState, MouseButton};
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
#[cfg(any(windows, target_os = "macos"))]
pub use native::encode_bgra;
