//! JSON-RPC 2.0 wire types, error codes, and strict request/notification parsing.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

/// Standard JSON-RPC 2.0 protocol version string.
pub const JSONRPC_VERSION: &str = "2.0";

/// JSON-RPC 2.0 `-32700` Parse error (invalid JSON or invalid UTF-8).
pub const PARSE_ERROR_CODE: i64 = -32700;

/// JSON-RPC 2.0 `-32600` Invalid Request (valid JSON that violates JSON-RPC 2.0 structure).
pub const INVALID_REQUEST_ERROR_CODE: i64 = -32600;

/// JSON-RPC 2.0 `-32601` Method not found.
pub const METHOD_NOT_FOUND_ERROR_CODE: i64 = -32601;

/// JSON-RPC 2.0 `-32602` Invalid params (also used for unknown MCP tools per MCP spec).
pub const INVALID_PARAMS_ERROR_CODE: i64 = -32602;

/// JSON-RPC 2.0 `-32603` Internal error.
pub const INTERNAL_ERROR_CODE: i64 = -32603;

/// Cordon MCP application error code indicating an `L2HumanConsent` ticket is required.
pub const CONSENT_REQUIRED_ERROR_CODE: i64 = -32001;

/// MCP lifecycle error code returned in strict mode before `notifications/initialized`.
pub const SERVER_NOT_INITIALIZED_ERROR_CODE: i64 = -32002;

/// Cordon MCP application error code for L3 forbidden actions, scope denials, or bad tickets.
pub const PERMISSION_DENIED_ERROR_CODE: i64 = -32003;

/// JSON-RPC 2.0 request or notification message.
///
/// Distinguishes absent `"id"` (`id == None`, a notification) from explicit `"id": null`
/// (`id == Some(Value::Null)`, a request expecting a response with `"id": null`).
#[derive(Clone, Deserialize)]
pub struct JsonRpcRequest {
    /// JSON-RPC version string; MUST equal `"2.0"`.
    pub jsonrpc: String,
    /// Request identifier (`None` for notifications; `Some(String | Number | Null)` for requests).
    #[serde(default, deserialize_with = "deserialize_present_id")]
    pub id: Option<Value>,
    /// Target JSON-RPC method name.
    pub method: String,
    /// Optional structured parameters (defaults to an empty JSON object).
    #[serde(default = "default_params")]
    pub params: Value,
}

impl fmt::Debug for JsonRpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonRpcRequest")
            .field("jsonrpc", &self.jsonrpc)
            .field("id", &self.id)
            .field("method", &self.method)
            .field("params", &redact_consent_signatures(&self.params))
            .finish()
    }
}

fn default_params() -> Value {
    Value::Object(Map::new())
}

fn deserialize_present_id<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

fn redact_consent_signatures(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "signature_b64" {
                    out.insert(k.clone(), Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k.clone(), redact_consent_signatures(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_consent_signatures).collect()),
        other => other.clone(),
    }
}

/// JSON-RPC 2.0 error object returned inside [`JsonRpcResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Numeric JSON-RPC 2.0 or application error code.
    pub code: i64,
    /// Human-readable diagnostic summary.
    pub message: String,
    /// Optional structured error details (for example, [`cordon_core::ConsentChallenge`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Echoed request identifier (or `null` for parse/invalid-request errors without a valid id).
    pub id: Value,
    /// Method result payload when successful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Structured error payload when failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Creates a successful JSON-RPC 2.0 response.
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Creates an error JSON-RPC 2.0 response.
    pub fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// Returns `true` iff `id` is a valid JSON-RPC 2.0 request identifier (string, number, or null).
pub(crate) fn is_valid_jsonrpc_id(id: &Value) -> bool {
    matches!(id, Value::Null | Value::String(_) | Value::Number(_))
}

/// Parses and validates a single JSON-RPC 2.0 request or notification line.
///
/// Strictly separates `-32700` Parse errors (malformed JSON) from `-32600` Invalid Request
/// errors (non-object JSON, invalid `id` type, missing/wrong `jsonrpc`, invalid `method`,
/// or non-structured `params`), and distinguishes absent `id` from `"id": null`.
///
/// # Examples
///
/// ```
/// use cordon_mcp::{parse_jsonrpc_line, INVALID_REQUEST_ERROR_CODE, PARSE_ERROR_CODE};
/// use serde_json::Value;
///
/// // Absent id -> notification (`id == None`)
/// let note = parse_jsonrpc_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
/// assert!(note.id.is_none());
///
/// // Explicit `"id": null` -> request (`id == Some(Value::Null)`)
/// let null_req = parse_jsonrpc_line(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#).unwrap();
/// assert_eq!(null_req.id, Some(Value::Null));
///
/// // Valid JSON but not an object -> -32600 Invalid Request
/// let invalid = parse_jsonrpc_line("123").unwrap_err();
/// assert_eq!(invalid.error.unwrap().code, INVALID_REQUEST_ERROR_CODE);
///
/// // Broken JSON -> -32700 Parse error
/// let malformed = parse_jsonrpc_line("{bad").unwrap_err();
/// assert_eq!(malformed.error.unwrap().code, PARSE_ERROR_CODE);
/// ```
pub fn parse_jsonrpc_line(line: &str) -> Result<JsonRpcRequest, Box<JsonRpcResponse>> {
    let raw: Value = serde_json::from_str(line).map_err(|err| {
        Box::new(JsonRpcResponse::err(
            Value::Null,
            PARSE_ERROR_CODE,
            format!("parse error: {err}"),
            None,
        ))
    })?;

    let Some(obj) = raw.as_object() else {
        return Err(Box::new(JsonRpcResponse::err(
            Value::Null,
            INVALID_REQUEST_ERROR_CODE,
            "invalid request: JSON value must be an object",
            None,
        )));
    };

    let id = match obj.get("id") {
        None => None,
        Some(val) if is_valid_jsonrpc_id(val) => Some(val.clone()),
        Some(_) => {
            return Err(Box::new(JsonRpcResponse::err(
                Value::Null,
                INVALID_REQUEST_ERROR_CODE,
                "invalid request 'id': must be a string, number, or null",
                None,
            )));
        }
    };
    let error_id = id.clone().unwrap_or(Value::Null);

    let jsonrpc = match obj.get("jsonrpc").and_then(Value::as_str) {
        Some(JSONRPC_VERSION) => JSONRPC_VERSION.to_string(),
        _ => {
            return Err(Box::new(JsonRpcResponse::err(
                error_id,
                INVALID_REQUEST_ERROR_CODE,
                "invalid jsonrpc version",
                None,
            )));
        }
    };

    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) if !m.is_empty() => m.to_string(),
        _ => {
            return Err(Box::new(JsonRpcResponse::err(
                error_id,
                INVALID_REQUEST_ERROR_CODE,
                "invalid request: missing or non-string 'method'",
                None,
            )));
        }
    };

    let params = match obj.get("params") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(val @ (Value::Object(_) | Value::Array(_))) => val.clone(),
        Some(_) => {
            return Err(Box::new(JsonRpcResponse::err(
                error_id,
                INVALID_REQUEST_ERROR_CODE,
                "invalid request: 'params' must be an object or array",
                None,
            )));
        }
    };

    Ok(JsonRpcRequest {
        jsonrpc,
        id,
        method,
        params,
    })
}
