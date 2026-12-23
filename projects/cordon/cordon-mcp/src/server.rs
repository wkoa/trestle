//! MCP protocol dispatcher backed by [`cordon_core::ActionRegistry`].

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use cordon_core::{
    ActionRegistry, ActionRequest, ConsentTicket, CordonError, ExecutionContext, RiskTier,
};
use serde_json::{json, Map, Value};

use crate::jsonrpc::{
    is_valid_jsonrpc_id, JsonRpcRequest, JsonRpcResponse, CONSENT_REQUIRED_ERROR_CODE,
    INTERNAL_ERROR_CODE, INVALID_PARAMS_ERROR_CODE, INVALID_REQUEST_ERROR_CODE, JSONRPC_VERSION,
    METHOD_NOT_FOUND_ERROR_CODE, PERMISSION_DENIED_ERROR_CODE, SERVER_NOT_INITIALIZED_ERROR_CODE,
};

/// Latest MCP protocol revision advertised by [`McpServer`].
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// All MCP protocol revisions supported during `initialize` negotiation.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];

const LIFECYCLE_UNINITIALIZED: u8 = 0;
const LIFECYCLE_INITIALIZING: u8 = 1;
const LIFECYCLE_INITIALIZED: u8 = 2;

/// Model Context Protocol (MCP) JSON-RPC 2.0 dispatcher over [`ActionRegistry`].
///
/// Enforces:
/// - MCP `initialize` version negotiation (`2025-03-26` and `2024-11-05`), `notifications/initialized`
///   lifecycle tracking (with optional strict gating via [`Self::with_strict_lifecycle`]), and `ping`.
/// - Zero-disclosure `tools/list` filtering (excludes `L3Forbidden` actions and any action outside
///   the caller's `principal ∩ agent` effective scopes) with standard MCP `annotations` and
///   `_meta.cordon` metadata.
/// - `tools/call` accepting signed [`ConsentTicket`]s via `params._meta.cordon_consent` (with
///   backward-compatible fallback to `params.arguments._cordon_consent`), strict `-32602` parameter
///   checks, and MCP `isError: true` formatting for handler execution failures.
#[derive(Debug, Clone)]
pub struct McpServer {
    server_name: String,
    server_version: String,
    registry: Arc<ActionRegistry>,
    strict_lifecycle: bool,
    lifecycle: Arc<AtomicU8>,
}

impl McpServer {
    /// Creates a new MCP server dispatcher with graceful lifecycle mode (`strict_lifecycle = false`).
    ///
    /// Call [`Self::with_strict_lifecycle(true)`](Self::with_strict_lifecycle) to require a
    /// completed `initialize` -> `notifications/initialized` handshake before serving `tools/*`.
    pub fn new(
        server_name: impl Into<String>,
        server_version: impl Into<String>,
        registry: Arc<ActionRegistry>,
    ) -> Self {
        Self {
            server_name: server_name.into(),
            server_version: server_version.into(),
            registry,
            strict_lifecycle: false,
            lifecycle: Arc::new(AtomicU8::new(LIFECYCLE_UNINITIALIZED)),
        }
    }

    /// Enables or disables strict MCP initialization lifecycle enforcement.
    ///
    /// When enabled, `tools/list` and `tools/call` return `-32002` until the client completes
    /// both `initialize` and `notifications/initialized`. `ping` and `initialize` remain allowed.
    pub fn with_strict_lifecycle(mut self, strict: bool) -> Self {
        self.strict_lifecycle = strict;
        self
    }

    /// Returns `true` once the server has received `notifications/initialized`.
    pub fn is_initialized(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) == LIFECYCLE_INITIALIZED
    }

    /// Returns a reference to the underlying [`ActionRegistry`].
    pub fn registry(&self) -> &Arc<ActionRegistry> {
        &self.registry
    }

    /// Dispatches a single parsed [`JsonRpcRequest`] under `ctx`.
    ///
    /// Returns `None` for valid JSON-RPC 2.0 notifications (requests with `id: None`).
    pub async fn handle(
        &self,
        ctx: &ExecutionContext,
        req: JsonRpcRequest,
    ) -> Option<JsonRpcResponse> {
        if let Some(ref id) = req.id {
            if !is_valid_jsonrpc_id(id) {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    INVALID_REQUEST_ERROR_CODE,
                    "invalid request 'id': must be a string, number, or null",
                    None,
                ));
            }
        }

        let error_id = req.id.clone().unwrap_or(Value::Null);
        if req.jsonrpc != JSONRPC_VERSION {
            return Some(JsonRpcResponse::err(
                error_id,
                INVALID_REQUEST_ERROR_CODE,
                "invalid jsonrpc version",
                None,
            ));
        }

        if req.method.is_empty() {
            return Some(JsonRpcResponse::err(
                error_id,
                INVALID_REQUEST_ERROR_CODE,
                "invalid request: missing 'method'",
                None,
            ));
        }

        // Notifications (absent `id`) never emit a response on valid JSON-RPC 2.0 messages.
        let Some(id) = req.id else {
            if req.method == "notifications/initialized" {
                if self.strict_lifecycle {
                    let _ = self.lifecycle.compare_exchange(
                        LIFECYCLE_INITIALIZING,
                        LIFECYCLE_INITIALIZED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                } else {
                    self.lifecycle
                        .store(LIFECYCLE_INITIALIZED, Ordering::Release);
                }
            }
            return None;
        };

        match req.method.as_str() {
            "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
            "initialize" => Some(self.handle_initialize(id, &req.params)),
            "tools/list" => {
                if let Some(err) = self.ensure_lifecycle_ready(&id) {
                    return Some(err);
                }
                Some(self.handle_tools_list(ctx, id))
            }
            "tools/call" => {
                if let Some(err) = self.ensure_lifecycle_ready(&id) {
                    return Some(err);
                }
                Some(self.handle_tool_call(ctx, id, req.params).await)
            }
            other => {
                if let Some(err) = self.ensure_lifecycle_ready(&id) {
                    return Some(err);
                }
                Some(JsonRpcResponse::err(
                    id,
                    METHOD_NOT_FOUND_ERROR_CODE,
                    format!("method not found: {other}"),
                    None,
                ))
            }
        }
    }

    fn ensure_lifecycle_ready(&self, id: &Value) -> Option<JsonRpcResponse> {
        if self.strict_lifecycle && !self.is_initialized() {
            return Some(JsonRpcResponse::err(
                id.clone(),
                SERVER_NOT_INITIALIZED_ERROR_CODE,
                "server not initialized: send 'initialize' followed by 'notifications/initialized'",
                None,
            ));
        }
        None
    }

    fn handle_initialize(&self, id: Value, params: &Value) -> JsonRpcResponse {
        let negotiated_version = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .filter(|requested| SUPPORTED_PROTOCOL_VERSIONS.contains(requested))
            .unwrap_or(MCP_PROTOCOL_VERSION);

        let _ = self.lifecycle.compare_exchange(
            LIFECYCLE_UNINITIALIZED,
            LIFECYCLE_INITIALIZING,
            Ordering::AcqRel,
            Ordering::Acquire,
        );

        JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": negotiated_version,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": self.server_name,
                    "version": self.server_version,
                }
            }),
        )
    }

    fn handle_tools_list(&self, ctx: &ExecutionContext, id: Value) -> JsonRpcResponse {
        let tools: Vec<Value> = self
            .registry
            .list_authorized(ctx)
            .into_iter()
            .map(|desc| {
                let (read_only, destructive, idempotent, open_world) =
                    tool_annotations_for_tier(desc.risk_tier);
                json!({
                    "name": desc.name,
                    "description": desc.description,
                    "inputSchema": desc.input_schema,
                    "annotations": {
                        "readOnlyHint": read_only,
                        "destructiveHint": destructive,
                        "idempotentHint": idempotent,
                        "openWorldHint": open_world,
                    },
                    "_meta": {
                        "cordon": {
                            "riskTier": desc.risk_tier,
                            "requiredScopes": desc.required_scopes,
                        }
                    }
                })
            })
            .collect();
        JsonRpcResponse::ok(id, json!({ "tools": tools }))
    }

    async fn handle_tool_call(
        &self,
        ctx: &ExecutionContext,
        id: Value,
        params: Value,
    ) -> JsonRpcResponse {
        let Some(params_obj) = params.as_object() else {
            return JsonRpcResponse::err(
                id,
                INVALID_PARAMS_ERROR_CODE,
                "tools/call params must be a JSON object",
                None,
            );
        };

        let Some(name) = params_obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return JsonRpcResponse::err(
                id,
                INVALID_PARAMS_ERROR_CODE,
                "missing or invalid tool 'name'",
                None,
            );
        };

        let mut args = match params_obj.get("arguments") {
            None | Some(Value::Null) => Value::Object(Map::new()),
            Some(val @ Value::Object(_)) => val.clone(),
            Some(_) => {
                return JsonRpcResponse::err(
                    id,
                    INVALID_PARAMS_ERROR_CODE,
                    "tool 'arguments' must be a JSON object",
                    None,
                );
            }
        };

        let consent = match extract_consent(params_obj, &mut args) {
            Ok(ticket) => ticket,
            Err(msg) => return JsonRpcResponse::err(id, INVALID_PARAMS_ERROR_CODE, msg, None),
        };

        let request = ActionRequest {
            action: name.to_string(),
            params: args,
            consent,
        };

        match self.registry.invoke(ctx, request).await {
            Ok(resp) => JsonRpcResponse::ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": resp.output.to_string() }],
                    "structuredContent": resp.output,
                    "isError": false,
                    "_meta": {
                        "auditSeq": resp.audit_seq,
                        "auditHash": resp.audit_hash,
                    }
                }),
            ),
            Err(CordonError::ConsentRequired(challenge)) => JsonRpcResponse::err(
                id,
                CONSENT_REQUIRED_ERROR_CODE,
                "human consent required",
                serde_json::to_value(challenge).ok(),
            ),
            Err(CordonError::ActionNotFound(missing)) => JsonRpcResponse::err(
                id,
                INVALID_PARAMS_ERROR_CODE,
                format!("unknown tool: {missing}"),
                None,
            ),
            Err(CordonError::InvalidParams(msg)) => {
                JsonRpcResponse::err(id, INVALID_PARAMS_ERROR_CODE, msg, None)
            }
            Err(err @ CordonError::InvalidIdentifier { .. }) => {
                JsonRpcResponse::err(id, INVALID_PARAMS_ERROR_CODE, err.to_string(), None)
            }
            Err(
                err @ (CordonError::ForbiddenAction(_)
                | CordonError::InsufficientScopes { .. }
                | CordonError::InvalidConsent(_)),
            ) => JsonRpcResponse::err(id, PERMISSION_DENIED_ERROR_CODE, err.to_string(), None),
            Err(CordonError::ExecutionFailed(err_msg)) => JsonRpcResponse::ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": err_msg }],
                    "isError": true,
                    "_meta": {
                        "error": "execution_failed",
                        "tool": name,
                    }
                }),
            ),
            Err(err) => JsonRpcResponse::err(id, INTERNAL_ERROR_CODE, err.to_string(), None),
        }
    }
}

fn tool_annotations_for_tier(tier: RiskTier) -> (bool, bool, bool, bool) {
    match tier {
        RiskTier::L0ReadOnly => (true, false, true, false),
        RiskTier::L1ReversibleDraft => (false, false, false, false),
        RiskTier::L2HumanConsent => (false, true, false, true),
        RiskTier::L3Forbidden => (false, true, false, true),
    }
}

fn extract_consent(
    params_obj: &Map<String, Value>,
    args: &mut Value,
) -> Result<Option<ConsentTicket>, String> {
    let meta_consent = params_obj
        .get("_meta")
        .and_then(Value::as_object)
        .and_then(|meta| meta.get("cordon_consent"))
        .filter(|val| !val.is_null());

    // Always strip legacy `_cordon_consent` from arguments so it never leaks into handlers.
    let legacy_consent = args
        .as_object_mut()
        .and_then(|obj| obj.remove("_cordon_consent"))
        .filter(|val| !val.is_null());

    if let Some(raw) = meta_consent {
        return serde_json::from_value::<ConsentTicket>(raw.clone())
            .map(Some)
            .map_err(|e| format!("invalid _meta.cordon_consent ticket: {e}"));
    }

    if let Some(raw) = legacy_consent {
        return serde_json::from_value::<ConsentTicket>(raw)
            .map(Some)
            .map_err(|e| format!("invalid arguments._cordon_consent ticket: {e}"));
    }

    Ok(None)
}
