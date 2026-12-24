//! Keyboard policy for a negotiated desktop session. No global keyboard hooks.
//! Keep the negotiated layout fixed until all held keys have been released.

/// Which key carries application shortcuts on this desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutKey {
    Control,
    Command,
}

/// Choose once the remote desktop has advertised a known keyboard convention.
/// Unknown peers must remain eligible for later negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutPolicy {
    Pending,
    Native,
    Exchange,
}

impl ShortcutPolicy {
    /// Apply the preference only across distinct shortcut conventions.
    pub fn negotiate(local: ShortcutKey, remote: Option<ShortcutKey>, enabled: bool) -> Self {
        match remote {
            None => Self::Pending,
            Some(key) if enabled && key != local => Self::Exchange,
            Some(_) => Self::Native,
        }
    }

    /// Swap the two modifier families without changing handedness. Call only
    /// for physical modifier identifiers, never for characters or text.
    pub fn map_modifier<T: Copy + Eq>(&self, value: T, control: [T; 2], command: [T; 2]) -> T {
        if *self == Self::Exchange {
            for (ctrl, cmd) in control.into_iter().zip(command) {
                if value == ctrl {
                    return cmd;
                }
                if value == cmd {
                    return ctrl;
                }
            }
        }
        value
    }
}

/// In translated input, prefer physical key events for shortcuts on a
/// Command-based destination. Level-three composition remains text input.
pub fn prefer_physical_key(destination: ShortcutKey, shortcut_held: bool, composing: bool) -> bool {
    destination == ShortcutKey::Command && shortcut_held && !composing
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_requires_a_known_peer_with_a_different_convention() {
        use ShortcutKey::{Command, Control};
        assert_eq!(
            ShortcutPolicy::negotiate(Control, None, true),
            ShortcutPolicy::Pending
        );
        for (local, remote) in [(Command, Control), (Control, Command)] {
            assert_eq!(
                ShortcutPolicy::negotiate(local, Some(remote), true),
                ShortcutPolicy::Exchange
            );
            assert_eq!(
                ShortcutPolicy::negotiate(local, Some(local), true),
                ShortcutPolicy::Native
            );
            assert_eq!(
                ShortcutPolicy::negotiate(local, Some(remote), false),
                ShortcutPolicy::Native
            );
        }
    }

    #[test]
    fn mapping_is_reversible_and_preserves_other_keys() {
        let map = |key| ShortcutPolicy::Exchange.map_modifier(key, [1, 2], [3, 4]);
        assert_eq!([1, 2, 3, 4, 5].map(map), [3, 4, 1, 2, 5]);
        for k in 0..=9 {
            assert_eq!(map(map(k)), k);
            assert_eq!(ShortcutPolicy::Pending.map_modifier(k, [1, 2], [3, 4]), k);
        }
    }

    #[test]
    fn text_and_composition_stay_on_the_text_path() {
        use ShortcutKey::{Command, Control};
        assert!(prefer_physical_key(Command, true, false));
        assert!(!prefer_physical_key(Control, true, false));
        assert!(!prefer_physical_key(Command, true, true));
        assert!(!prefer_physical_key(Command, false, false));
    }
}
