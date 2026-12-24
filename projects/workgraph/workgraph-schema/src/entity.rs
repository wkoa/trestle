//! Canonical workspace entity URIs (`workgraph://<kind>/<id>`) and strict identifier validation.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::SchemaError;

/// Canonical URI scheme prefix for Workgraph entities.
pub const ENTITY_URI_SCHEME: &str = "workgraph://";

/// Maximum permitted length of an entity identifier segment.
pub const MAX_ENTITY_ID_LEN: usize = 128;

/// First-class object kinds addressable across an Agent-Native workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    /// Chat or feed message.
    Message,
    /// Conversation thread.
    Thread,
    /// Dual-representation workspace document.
    Document,
    /// Individual addressable block inside a document.
    Block,
    /// Tracked task or issue item.
    Task,
    /// Standard Operating Procedure definition.
    Sop,
    /// Active or completed SOP execution run.
    SopRun,
    /// Human-in-the-loop approval record.
    Approval,
    /// Managed endpoint or device.
    Endpoint,
    /// Interactive workspace / IM collaboration card.
    Card,
    /// A project containing delegations and linked materials.
    Project,
    /// A versioned candidate deliverable.
    Artifact,
    /// A message stored in a mailbox, distinct from a chat message.
    Mail,
    /// A private captured note, not a chat message.
    Note,
}

impl EntityKind {
    /// Returns the canonical lowercase path segment for this entity kind.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Thread => "thread",
            Self::Document => "document",
            Self::Block => "block",
            Self::Task => "task",
            Self::Sop => "sop",
            Self::SopRun => "sop_run",
            Self::Approval => "approval",
            Self::Endpoint => "endpoint",
            Self::Card => "card",
            Self::Project => "project",
            Self::Artifact => "artifact",
            Self::Mail => "mail",
            Self::Note => "note",
        }
    }
}

impl fmt::Display for EntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EntityKind {
    type Err = SchemaError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "message" => Ok(Self::Message),
            "thread" => Ok(Self::Thread),
            "document" => Ok(Self::Document),
            "block" => Ok(Self::Block),
            "task" => Ok(Self::Task),
            "sop" => Ok(Self::Sop),
            "sop_run" => Ok(Self::SopRun),
            "approval" => Ok(Self::Approval),
            "endpoint" => Ok(Self::Endpoint),
            "card" => Ok(Self::Card),
            "project" => Ok(Self::Project),
            "artifact" => Ok(Self::Artifact),
            "mail" => Ok(Self::Mail),
            "note" => Ok(Self::Note),
            other => Err(SchemaError::UnknownEntityKind(other.to_string())),
        }
    }
}

/// Typed reference to any workspace entity (`workgraph://<kind>/<id>`).
///
/// # Examples
///
/// ```
/// use workgraph_schema::{EntityKind, EntityRef};
///
/// let parsed: EntityRef = "workgraph://document/inc-42".parse().unwrap();
/// assert_eq!(parsed.kind, EntityKind::Document);
/// assert_eq!(parsed.id, "inc-42");
/// assert_eq!(parsed.to_uri(), "workgraph://document/inc-42");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntityRef {
    /// Workspace object kind.
    pub kind: EntityKind,
    /// Validated canonical identifier segment.
    pub id: String,
}

impl EntityRef {
    /// Creates and validates an [`EntityRef`].
    pub fn new(kind: EntityKind, id: impl Into<String>) -> Result<Self, SchemaError> {
        let id = id.into();
        validate_entity_id(&id)?;
        Ok(Self { kind, id })
    }

    /// Parses a `workgraph://<kind>/<id>` URI string into a validated [`EntityRef`].
    pub fn parse_uri(uri: &str) -> Result<Self, SchemaError> {
        let Some(rest) = uri.strip_prefix(ENTITY_URI_SCHEME) else {
            return Err(SchemaError::InvalidScheme);
        };
        let Some((raw_kind, raw_id)) = rest.split_once('/') else {
            return Err(SchemaError::MalformedUri);
        };
        if raw_id.contains('/') {
            return Err(SchemaError::MalformedUri);
        }
        let kind = EntityKind::from_str(raw_kind)?;
        Self::new(kind, raw_id)
    }

    /// Formats this reference as a canonical `workgraph://<kind>/<id>` URI.
    pub fn to_uri(&self) -> String {
        format!("{ENTITY_URI_SCHEME}{}/{}", self.kind.as_str(), self.id)
    }
}

impl fmt::Display for EntityRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ENTITY_URI_SCHEME}{}/{}", self.kind.as_str(), self.id)
    }
}

impl FromStr for EntityRef {
    type Err = SchemaError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_uri(s)
    }
}

/// Validates a canonical entity, block, card, or action identifier.
///
/// Identifiers must:
/// - Be non-empty and at most [`MAX_ENTITY_ID_LEN`] ASCII bytes.
/// - Start with an ASCII lowercase letter or digit.
/// - Contain only ASCII lowercase letters, digits, `-`, `_`, and `.`.
/// - Contain no path traversal (`..`) and no leading or trailing dots.
/// - Not collide with Windows reserved device names (`con`, `prn`, `aux`, `nul`,
///   `com1`..=`com9`, `lpt1`..=`lpt9`, including dotted variants such as `con.txt`).
pub fn validate_entity_id(id: &str) -> Result<(), SchemaError> {
    if id.is_empty()
        || id.len() > MAX_ENTITY_ID_LEN
        || id.contains("..")
        || id.starts_with('.')
        || id.ends_with('.')
    {
        return Err(SchemaError::InvalidEntityId(id.to_string()));
    }
    let valid_chars = id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'));
    let starts_alnum = id
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !valid_chars || !starts_alnum || is_windows_reserved_name(id) {
        return Err(SchemaError::InvalidEntityId(id.to_string()));
    }
    Ok(())
}

fn is_windows_reserved_name(id: &str) -> bool {
    let stem = id.split('.').next().unwrap_or(id);
    matches!(
        stem,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

#[cfg(test)]
mod compatibility {
    use super::*;

    #[test]
    fn canonical_references_round_trip_across_json_and_uri(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for name in [
            "message", "thread", "document", "block", "task", "sop", "sop_run", "approval",
            "endpoint", "card", "mail", "project", "artifact", "note",
        ] {
            let uri = format!("workgraph://{name}/item-1");
            let value = EntityRef::parse_uri(&uri)?;
            assert_eq!(value.to_uri(), uri);
            let wire = serde_json::to_value(&value)?;
            assert_eq!(wire["kind"], name);
            assert_eq!(serde_json::from_value::<EntityRef>(wire)?, value);
            assert!(EntityRef::parse_uri(&format!("workgraph://{name}/../item")).is_err());
        }
        Ok(())
    }
}
