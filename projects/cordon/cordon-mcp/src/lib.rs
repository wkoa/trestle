//! Cordon MCP: exposes a [`cordon_core::ActionRegistry`] as a JSON-RPC 2.0
//! Model Context Protocol server while preserving L0-L3 risk enforcement and
//! signed HITL consent verification.

use std::io;
use std::sync::Arc;

use cordon_core::{ActionRegistry, ActionRequest, ConsentTicket, CordonError, ExecutionContext};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const CONSENT_REQUIRED_ERROR_CODE: i64 = -32001;
pub const PERMISSION_DENIED_ERROR_CODE: i64 = -32003;
pub const MAX_STDIO_LINE_BYTES: usize = 256 * 1024;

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

    /// Serves newline-delimited JSON-RPC 2.0 requests over arbitrary async I/O streams.
    ///
    /// Empty lines are ignored. Lines exceeding [`MAX_STDIO_LINE_BYTES`] receive a JSON-RPC
    /// `-32600` error response, malformed JSON receives a `-32700` parse error response with
    /// `id: null`, and notifications without an `id` produce no response.
    pub async fn serve_io<R, W>(
        &self,
        ctx: &ExecutionContext,
        mut reader: R,
        mut writer: W,
    ) -> io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            match read_bounded_line(&mut reader, MAX_STDIO_LINE_BYTES).await? {
                LineFrame::Eof => return Ok(()),
                LineFrame::TooLarge => {
                    let msg = "request exceeds maximum line size";
                    let resp = JsonRpcResponse::err(Value::Null, -32600, msg, None);
                    write_json_line(&mut writer, &resp).await?;
                }
                LineFrame::Line(raw) => {
                    let text = match std::str::from_utf8(&raw) {
                        Ok(text) => text,
                        Err(err) => {
                            let msg = format!("parse error: {err}");
                            let resp = JsonRpcResponse::err(Value::Null, -32700, msg, None);
                            write_json_line(&mut writer, &resp).await?;
                            continue;
                        }
                    };
                    let trimmed = text.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
                        Ok(req) => req,
                        Err(err) => {
                            let msg = format!("parse error: {err}");
                            let resp = JsonRpcResponse::err(Value::Null, -32700, msg, None);
                            write_json_line(&mut writer, &resp).await?;
                            continue;
                        }
                    };
                    if let Some(resp) = self.handle(ctx, req).await {
                        write_json_line(&mut writer, &resp).await?;
                    }
                }
            }
        }
    }

    /// Serves newline-delimited JSON-RPC 2.0 MCP requests over process stdin/stdout.
    pub async fn serve_stdio(&self, ctx: &ExecutionContext) -> io::Result<()> {
        let reader = BufReader::new(tokio::io::stdin());
        let writer = tokio::io::stdout();
        self.serve_io(ctx, reader, writer).await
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

enum LineFrame {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<LineFrame> {
    let mut buf = Vec::new();
    let mut oversized = false;

    loop {
        let (consumed, finished) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if oversized {
                    return Ok(LineFrame::TooLarge);
                }
                if buf.is_empty() {
                    return Ok(LineFrame::Eof);
                }
                return Ok(LineFrame::Line(buf));
            }

            let newline = available.iter().position(|&b| b == b'\n');
            let (consumed, chunk_len, finished) = match newline {
                Some(pos) => (pos + 1, pos, true),
                None => (available.len(), available.len(), false),
            };

            if !oversized {
                if buf.len().saturating_add(chunk_len) > max_bytes {
                    oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&available[..chunk_len]);
                }
            }

            (consumed, finished)
        };

        reader.consume(consumed);

        if finished {
            if oversized {
                return Ok(LineFrame::TooLarge);
            }
            return Ok(LineFrame::Line(buf));
        }
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &JsonRpcResponse,
) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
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

    struct TestClient {
        writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        lines: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    }

    impl TestClient {
        fn new(stream: tokio::io::DuplexStream) -> Self {
            let (read_half, write_half) = tokio::io::split(stream);
            Self {
                writer: write_half,
                lines: BufReader::new(read_half),
            }
        }

        async fn write_raw(&mut self, bytes: &[u8]) {
            self.writer.write_all(bytes).await.unwrap();
            self.writer.flush().await.unwrap();
        }

        async fn send_raw(&mut self, bytes: &[u8]) -> JsonRpcResponse {
            self.write_raw(bytes).await;
            let mut line = String::new();
            let read = self.lines.read_line(&mut line).await.unwrap();
            assert!(read > 0);
            serde_json::from_str(line.trim()).unwrap()
        }

        async fn send_json(&mut self, payload: &Value) -> JsonRpcResponse {
            let mut wire = serde_json::to_vec(payload).unwrap();
            wire.push(b'\n');
            self.send_raw(&wire).await
        }

        async fn close(mut self) {
            self.writer.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn serve_io_handles_mcp_lifecycle_hitl_and_parse_errors() {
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

        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (server_rx, server_tx) = tokio::io::split(server_stream);
        let mut client = TestClient::new(client_stream);

        let server_task = tokio::spawn(async move {
            let reader = BufReader::new(server_rx);
            server.serve_io(&ctx, reader, server_tx).await
        });

        // Empty lines are ignored before the first request.
        client.write_raw(b"\n   \r\n").await;

        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        });
        let init = client.send_json(&init_req).await;
        let init_res = init.result.unwrap();
        assert_eq!(init_res["protocolVersion"], json!(MCP_PROTOCOL_VERSION));

        // Notifications (no id) produce no response line.
        let note = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
        client.write_raw(note).await;

        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        let list = client.send_json(&list_req).await;
        let list_res = list.result.unwrap();
        assert_eq!(list_res["tools"][0]["name"], json!("health.ping"));

        let call_no_ticket = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "health.ping",
                "arguments": { "host": "192.0.2.1" }
            }
        });
        let blocked = client.send_json(&call_no_ticket).await;
        assert_eq!(blocked.error.unwrap().code, CONSENT_REQUIRED_ERROR_CODE);

        let ticket = consent.issue(
            "health.ping",
            &json!({ "host": "192.0.2.1" }),
            "bob@example.com",
            Duration::seconds(30),
        );
        let call_signed = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "health.ping",
                "arguments": {
                    "host": "192.0.2.1",
                    "_cordon_consent": ticket
                }
            }
        });
        let ok = client.send_json(&call_signed).await;
        let ok_res = ok.result.unwrap();
        let host = &ok_res["structuredContent"]["pong"]["host"];
        assert_eq!(host, &json!("192.0.2.1"));

        let malformed = client.send_raw(b"{not valid json\n").await;
        assert_eq!(malformed.id, Value::Null);
        assert_eq!(malformed.error.unwrap().code, -32700);

        client.close().await;
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn serve_io_rejects_oversized_line_and_recovers() {
        let consent = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut reg = ActionRegistry::new(consent, audit);
        reg.register(Arc::new(PingTool));
        let server = McpServer::new("cordon-test", "0.1.0", Arc::new(reg));

        let ctx = ExecutionContext {
            principal: Principal {
                id: "bob@example.com".into(),
                scopes: BTreeSet::from(["ops:run".to_string()]),
                device_fingerprint: None,
            },
            agent: None,
        };

        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (server_rx, server_tx) = tokio::io::split(server_stream);
        let mut client = TestClient::new(client_stream);

        let server_task = tokio::spawn(async move {
            let reader = BufReader::new(server_rx);
            server.serve_io(&ctx, reader, server_tx).await
        });

        let mut oversized = vec![b'a'; MAX_STDIO_LINE_BYTES + 32];
        oversized.push(b'\n');
        let err_resp = client.send_raw(&oversized).await;
        assert_eq!(err_resp.id, Value::Null);
        assert_eq!(err_resp.error.unwrap().code, -32600);

        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "initialize",
            "params": {}
        });
        let ok = client.send_json(&init_req).await;
        assert_eq!(ok.id, json!(9));
        assert!(ok.result.is_some());

        client.close().await;
        server_task.await.unwrap().unwrap();
    }
}
