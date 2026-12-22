//! Cordon MCP: exposes a [`cordon_core::ActionRegistry`] as a JSON-RPC 2.0
//! Model Context Protocol server while preserving L0-L3 risk enforcement and
//! signed HITL consent verification.

use std::sync::Arc;

use cordon_core::{ActionRegistry, ActionRequest, ConsentTicket, CordonError, ExecutionContext};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const CONSENT_REQUIRED_ERROR_CODE: i64 = -32001;
pub const PERMISSION_DENIED_ERROR_CODE: i64 = -32003;

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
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

/// Stateless MCP protocol dispatcher backed by a [`cordon_core::ActionRegistry`].
#[derive(Debug, Clone)]
pub struct McpServer {
    server_name: String,
    server_version: String,
    registry: Arc<ActionRegistry>,
}

impl McpServer {
    pub fn new(
        server_name: impl Into<String>,
        server_version: impl Into<String>,
        registry: Arc<ActionRegistry>,
    ) -> Self {
        Self {
            server_name: server_name.into(),
            server_version: server_version.into(),
            registry,
        }
    }

    pub async fn handle(
        &self,
        ctx: &ExecutionContext,
        req: JsonRpcRequest,
    ) -> Option<JsonRpcResponse> {
        let id = req.id?;
        if req.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::err(
                id,
                -32600,
                "invalid jsonrpc version",
                None,
            ));
        }

        match req.method.as_str() {
            "initialize" => Some(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": self.server_name,
                        "version": self.server_version,
                    }
                }),
            )),
            "tools/list" => {
                let tools: Vec<Value> = self
                    .registry
                    .list()
                    .into_iter()
                    .map(|desc| {
                        json!({
                            "name": desc.name,
                            "description": desc.description,
                            "inputSchema": desc.input_schema,
                            "annotations": {
                                "riskTier": desc.risk_tier,
                                "requiredScopes": desc.required_scopes,
                            }
                        })
                    })
                    .collect();
                Some(JsonRpcResponse::ok(id, json!({ "tools": tools })))
            }
            "tools/call" => Some(self.handle_tool_call(ctx, id, req.params).await),
            other => Some(JsonRpcResponse::err(
                id,
                -32601,
                format!("method not found: {other}"),
                None,
            )),
        }
    }

    async fn handle_tool_call(
        &self,
        ctx: &ExecutionContext,
        id: Value,
        params: Value,
    ) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return JsonRpcResponse::err(id, -32602, "missing tool 'name'", None);
        };
        let mut args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let consent = match extract_consent(&mut args) {
            Ok(ticket) => ticket,
            Err(msg) => return JsonRpcResponse::err(id, -32602, msg, None),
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
                    "meta": {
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
            Err(CordonError::ActionNotFound(missing)) => {
                JsonRpcResponse::err(id, -32601, format!("unknown tool: {missing}"), None)
            }
            Err(err) => {
                let code = match err {
                    CordonError::ForbiddenAction(_)
                    | CordonError::InsufficientScopes { .. }
                    | CordonError::InvalidConsent(_) => PERMISSION_DENIED_ERROR_CODE,
                    _ => -32000,
                };
                JsonRpcResponse::err(id, code, err.to_string(), None)
            }
        }
    }
}

fn extract_consent(args: &mut Value) -> Result<Option<ConsentTicket>, String> {
    let Some(obj) = args.as_object_mut() else {
        return Ok(None);
    };
    let Some(raw) = obj.remove("_cordon_consent") else {
        return Ok(None);
    };
    serde_json::from_value::<ConsentTicket>(raw)
        .map(Some)
        .map_err(|e| format!("invalid _cordon_consent ticket: {e}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use async_trait::async_trait;
    use chrono::Duration;
    use cordon_core::{
        ActionDescriptor, ActionHandler, AgentIdentity, AuditLog, ConsentAuthority, Principal,
        RiskTier,
    };

    use super::*;

    struct PingTool;

    #[async_trait]
    impl ActionHandler for PingTool {
        fn descriptor(&self) -> ActionDescriptor {
            ActionDescriptor {
                name: "health.ping".into(),
                description: "Check service reachability".into(),
                risk_tier: RiskTier::L2HumanConsent,
                required_scopes: vec!["ops:run".into()],
                input_schema: json!({ "type": "object" }),
            }
        }

        async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
            Ok(json!({ "pong": params }))
        }
    }

    #[tokio::test]
    async fn mcp_lists_tools_and_enforces_hitl_ticket() {
        let consent = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut reg = ActionRegistry::new(Arc::clone(&consent), audit);
        reg.register(Arc::new(PingTool));
        let server = McpServer::new("cordon-test", "0.1.0", Arc::new(reg));

        let ctx = ExecutionContext {
            principal: Principal {
                id: "bob@example.com".into(),
                scopes: BTreeSet::from(["ops:run".to_string()]),
                device_fingerprint: None,
            },
            agent: Some(AgentIdentity {
                id: "assistant".into(),
                allowed_scopes: BTreeSet::from(["ops:run".to_string()]),
            }),
        };

        let list = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(1)),
                    method: "tools/list".into(),
                    params: json!({}),
                },
            )
            .await
            .unwrap();
        let list_result = list.result.unwrap();
        assert_eq!(list_result["tools"][0]["name"], json!("health.ping"));

        let blocked = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(2)),
                    method: "tools/call".into(),
                    params: json!({
                        "name": "health.ping",
                        "arguments": { "host": "192.0.2.1" }
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(blocked.error.unwrap().code, CONSENT_REQUIRED_ERROR_CODE);

        let ticket = consent.issue(
            "health.ping",
            &json!({ "host": "192.0.2.1" }),
            "bob@example.com",
            Duration::seconds(30),
        );
        let ok = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(3)),
                    method: "tools/call".into(),
                    params: json!({
                        "name": "health.ping",
                        "arguments": {
                            "host": "192.0.2.1",
                            "_cordon_consent": ticket
                        }
                    }),
                },
            )
            .await
            .unwrap();
        let ok_result = ok.result.unwrap();
        let host = &ok_result["structuredContent"]["pong"]["host"];
        assert_eq!(host, &json!("192.0.2.1"));
    }
}
