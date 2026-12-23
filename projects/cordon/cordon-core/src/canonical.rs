//! Deterministic canonical JSON encoding and SHA-256 digest computation.
//!
//! Object keys are recursively sorted in lexicographical UTF-8 byte order and serialized
//! directly to a byte buffer, ensuring identical output regardless of whether
//! `serde_json/preserve_order` is enabled anywhere in the dependency graph.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::CordonError;

/// Maximum permitted JSON nesting depth during canonicalization to prevent stack exhaustion.
pub const MAX_CANONICAL_JSON_DEPTH: usize = 64;

/// Encodes `value` into deterministic canonical JSON bytes with sorted object keys.
///
/// Fails with [`CordonError::InvalidParams`] if JSON nesting exceeds
/// [`MAX_CANONICAL_JSON_DEPTH`] or if serialization encounters an invalid JSON value.
///
/// # Examples
///
/// ```
/// use cordon_core::canonical_json_bytes;
/// use serde_json::json;
///
/// let a = canonical_json_bytes(&json!({ "b": 2, "a": 1 })).unwrap();
/// let b = canonical_json_bytes(&json!({ "a": 1, "b": 2 })).unwrap();
/// assert_eq!(a, b);
/// assert_eq!(a, br#"{"a":1,"b":2}"#);
/// ```
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, CordonError> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out, 0)?;
    Ok(out)
}

/// Computes a deterministic hex-encoded SHA-256 digest of a canonicalized JSON value.
///
/// Object keys at every nesting level are sorted lexicographically prior to hashing, so
/// semantically equivalent JSON objects always yield identical digests even when
/// `serde_json/preserve_order` is active.
///
/// Fails with [`CordonError::InvalidParams`] if nesting depth exceeds
/// [`MAX_CANONICAL_JSON_DEPTH`].
///
/// # Examples
///
/// ```
/// use cordon_core::canonical_json_digest;
/// use serde_json::json;
///
/// let d1 = canonical_json_digest(&json!({ "target": "198.51.100.10", "mode": "split" })).unwrap();
/// let d2 = canonical_json_digest(&json!({ "mode": "split", "target": "198.51.100.10" })).unwrap();
/// assert_eq!(d1, d2);
/// assert_eq!(d1.len(), 64);
/// ```
pub fn canonical_json_digest(value: &Value) -> Result<String, CordonError> {
    let bytes = canonical_json_bytes(value)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), CordonError> {
    if depth > MAX_CANONICAL_JSON_DEPTH {
        return Err(CordonError::InvalidParams(format!(
            "JSON nesting depth exceeds maximum of {MAX_CANONICAL_JSON_DEPTH}"
        )));
    }

    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_writer(&mut *out, value).map_err(|err| {
                CordonError::InvalidParams(format!("failed to encode canonical JSON value: {err}"))
            })?;
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));
            out.push(b'{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key).map_err(|err| {
                    CordonError::InvalidParams(format!(
                        "failed to encode canonical JSON key: {err}"
                    ))
                })?;
                out.push(b':');
                write_canonical_json(val, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }

    Ok(())
}
