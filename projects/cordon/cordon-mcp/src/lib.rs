//! Cordon MCP: exposes a [`cordon_core::ActionRegistry`] as a JSON-RPC 2.0
//! Model Context Protocol (MCP) server while preserving L0–L3 risk enforcement,
//! On-Behalf-Of scope filtering, and signed HITL consent verification.
//!
//! # Modules
//!
//! - [`jsonrpc`]: Strict JSON-RPC 2.0 request/response types, error codes, and parser.
//! - [`server`]: [`McpServer`] protocol dispatcher supporting `initialize`, `ping`,
//!   `notifications/initialized`, zero-disclosure `tools/list`, and `tools/call`.
//! - [`transport`]: Bounded newline-delimited async `stdio` and generic I/O framing.
//!
//! # Quick Example
//!
//! ```
//! use std::collections::BTreeSet;
//! use std::sync::Arc;
//!
//! use cordon_core::{ActionRegistry, AuditLog, ConsentAuthority, ExecutionContext, Principal};
//! use cordon_mcp::{JsonRpcRequest, McpServer};
//! use serde_json::json;
//!
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! let authority = Arc::new(ConsentAuthority::generate());
//! let audit = Arc::new(AuditLog::new());
//! let registry = Arc::new(ActionRegistry::new(authority, audit));
//! let server = McpServer::new("cordon-doc", "0.1.0", registry);
//!
//! let ctx = ExecutionContext {
//!     principal: Principal {
//!         id: "alice@example.com".into(),
//!         scopes: BTreeSet::new(),
//!         device_fingerprint: None,
//!     },
//!     agent: None,
//! };
//!
//! let resp = server
//!     .handle(
//!         &ctx,
//!         JsonRpcRequest {
//!             jsonrpc: "2.0".into(),
//!             id: Some(json!(1)),
//!             method: "ping".into(),
//!             params: json!({}),
//!         },
//!     )
//!     .await
//!     .unwrap();
//! assert_eq!(resp.result, Some(json!({})));
//! # });
//! ```

pub mod jsonrpc;
pub mod server;
pub mod transport;

pub use jsonrpc::{
    parse_jsonrpc_line, JsonRpcError, JsonRpcRequest, JsonRpcResponse, CONSENT_REQUIRED_ERROR_CODE,
    INTERNAL_ERROR_CODE, INVALID_PARAMS_ERROR_CODE, INVALID_REQUEST_ERROR_CODE, JSONRPC_VERSION,
    METHOD_NOT_FOUND_ERROR_CODE, PARSE_ERROR_CODE, PERMISSION_DENIED_ERROR_CODE,
    SERVER_NOT_INITIALIZED_ERROR_CODE,
};
pub use server::{McpServer, MCP_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS};
pub use transport::MAX_STDIO_LINE_BYTES;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use async_trait::async_trait;
    use chrono::Duration;
    use cordon_core::{
        ActionDescriptor, ActionHandler, ActionRegistry, AgentIdentity, AuditLog, ConsentAuthority,
        ExecutionContext, Principal, RiskTier,
    };
    use serde_json::{json, Value};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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
                input_schema: json!({
                    "type": "object",
                    "required": ["host"],
                    "properties": { "host": { "type": "string" } },
                    "additionalProperties": false
                }),
            }
        }

        async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
            Ok(json!({ "pong": params }))
        }
    }

    struct InspectTool;

    #[async_trait]
    impl ActionHandler for InspectTool {
        fn descriptor(&self) -> ActionDescriptor {
            ActionDescriptor {
                name: "net.inspect".into(),
                description: "Read-only interface check".into(),
                risk_tier: RiskTier::L0ReadOnly,
                required_scopes: vec!["net:read".into()],
                input_schema: json!({ "type": "object" }),
            }
        }

        async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
            Ok(json!({ "status": "ok" }))
        }
    }

    struct AdminTool;

    #[async_trait]
    impl ActionHandler for AdminTool {
        fn descriptor(&self) -> ActionDescriptor {
            ActionDescriptor {
                name: "admin.reset".into(),
                description: "Reset system state".into(),
                risk_tier: RiskTier::L1ReversibleDraft,
                required_scopes: vec!["admin:write".into()],
                input_schema: json!({ "type": "object" }),
            }
        }

        async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
            Ok(json!({ "reset": true }))
        }
    }

    struct ForbiddenTool;

    #[async_trait]
    impl ActionHandler for ForbiddenTool {
        fn descriptor(&self) -> ActionDescriptor {
            ActionDescriptor {
                name: "keys.export".into(),
                description: "Hard-forbidden raw key export".into(),
                risk_tier: RiskTier::L3Forbidden,
                required_scopes: vec![],
                input_schema: json!({ "type": "object" }),
            }
        }

        async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
            Err("must never run".into())
        }
    }

    struct FailingTool;

    #[async_trait]
    impl ActionHandler for FailingTool {
        fn descriptor(&self) -> ActionDescriptor {
            ActionDescriptor {
                name: "net.fail".into(),
                description: "Simulated handler failure".into(),
                risk_tier: RiskTier::L0ReadOnly,
                required_scopes: vec!["ops:run".into()],
                input_schema: json!({ "type": "object" }),
            }
        }

        async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
            Err("upstream timeout on 192.0.2.5".into())
        }
    }

    fn make_ctx(scopes: &[&str]) -> ExecutionContext {
        let set: BTreeSet<String> = scopes.iter().map(|s| (*s).to_string()).collect();
        ExecutionContext {
            principal: Principal {
                id: "bob@example.com".into(),
                scopes: set.clone(),
                device_fingerprint: None,
            },
            agent: Some(AgentIdentity {
                id: "assistant".into(),
                allowed_scopes: set,
            }),
        }
    }

    fn build_server() -> (McpServer, Arc<ConsentAuthority>, Arc<AuditLog>) {
        let consent = Arc::new(ConsentAuthority::generate());
        let audit = Arc::new(AuditLog::new());
        let mut reg = ActionRegistry::new(Arc::clone(&consent), Arc::clone(&audit));
        reg.register(Arc::new(PingTool)).unwrap();
        reg.register(Arc::new(InspectTool)).unwrap();
        reg.register(Arc::new(AdminTool)).unwrap();
        reg.register(Arc::new(ForbiddenTool)).unwrap();
        reg.register(Arc::new(FailingTool)).unwrap();
        let server = McpServer::new("cordon-test", "0.1.0", Arc::new(reg));
        (server, consent, audit)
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
    async fn tools_list_filters_l3_and_unauthorized_tools_with_mcp_annotations() {
        let (server, _consent, _audit) = build_server();
        let ctx = make_ctx(&["ops:run", "net:read"]);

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
        let tools = list.result.unwrap()["tools"].as_array().unwrap().clone();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();

        // L3 (`keys.export`) and unauthorized (`admin.reset`) must be excluded.
        assert_eq!(names, ["health.ping", "net.fail", "net.inspect"]);

        // Check standard MCP annotations + _meta.cordon for L2 (`health.ping`) and L0 (`net.inspect`).
        assert_eq!(tools[0]["annotations"]["readOnlyHint"], json!(false));
        assert_eq!(tools[0]["annotations"]["destructiveHint"], json!(true));
        assert_eq!(tools[0]["annotations"]["idempotentHint"], json!(false));
        assert_eq!(tools[0]["annotations"]["openWorldHint"], json!(true));
        assert_eq!(
            tools[0]["_meta"]["cordon"]["riskTier"],
            json!("l2_human_consent")
        );

        assert_eq!(tools[2]["annotations"]["readOnlyHint"], json!(true));
        assert_eq!(tools[2]["annotations"]["destructiveHint"], json!(false));
        assert_eq!(tools[2]["annotations"]["idempotentHint"], json!(true));
        assert_eq!(tools[2]["annotations"]["openWorldHint"], json!(false));
        assert_eq!(
            tools[2]["_meta"]["cordon"]["riskTier"],
            json!("l0_read_only")
        );
    }

    #[tokio::test]
    async fn tools_call_supports_meta_consent_legacy_fallback_errors_and_is_error() {
        let (server, consent, _audit) = build_server();
        let ctx = make_ctx(&["ops:run"]);

        // Missing consent -> -32001 challenge.
        let blocked = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(1)),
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

        // Preferred path: params._meta.cordon_consent (arguments stay clean for additionalProperties: false!).
        let ticket_meta = consent
            .issue(
                "health.ping",
                &json!({ "host": "192.0.2.1" }),
                "bob@example.com",
                Duration::seconds(30),
            )
            .unwrap();
        let req_meta = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "tools/call".into(),
            params: json!({
                "name": "health.ping",
                "arguments": { "host": "192.0.2.1" },
                "_meta": { "cordon_consent": ticket_meta }
            }),
        };
        assert!(!format!("{req_meta:?}").contains(&ticket_meta.signature_b64));
        let ok_meta = server.handle(&ctx, req_meta).await.unwrap().result.unwrap();
        assert_eq!(ok_meta["isError"], json!(false));
        assert_eq!(
            ok_meta["structuredContent"]["pong"]["host"],
            json!("192.0.2.1")
        );
        assert!(ok_meta["_meta"]["auditSeq"].as_u64().is_some());
        assert!(ok_meta.get("meta").is_none());

        // Backward-compatible fallback: params.arguments._cordon_consent (stripped before schema/handler).
        let ticket_legacy = consent
            .issue(
                "health.ping",
                &json!({ "host": "192.0.2.2" }),
                "bob@example.com",
                Duration::seconds(30),
            )
            .unwrap();
        let ok_legacy = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(3)),
                    method: "tools/call".into(),
                    params: json!({
                        "name": "health.ping",
                        "arguments": {
                            "host": "192.0.2.2",
                            "_cordon_consent": ticket_legacy
                        }
                    }),
                },
            )
            .await
            .unwrap()
            .result
            .unwrap();
        assert_eq!(
            ok_legacy["structuredContent"]["pong"]["host"],
            json!("192.0.2.2")
        );

        // Non-object arguments -> -32602 Invalid params.
        let bad_args = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(4)),
                    method: "tools/call".into(),
                    params: json!({ "name": "health.ping", "arguments": ["bad"] }),
                },
            )
            .await
            .unwrap();
        assert_eq!(bad_args.error.unwrap().code, INVALID_PARAMS_ERROR_CODE);

        // Unknown tool -> -32602 (per MCP spec, not -32601).
        let unknown = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(5)),
                    method: "tools/call".into(),
                    params: json!({ "name": "does.not.exist", "arguments": {} }),
                },
            )
            .await
            .unwrap();
        assert_eq!(unknown.error.unwrap().code, INVALID_PARAMS_ERROR_CODE);

        // Handler execution failure -> MCP result with isError: true and _meta.
        let failed = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(6)),
                    method: "tools/call".into(),
                    params: json!({ "name": "net.fail", "arguments": {} }),
                },
            )
            .await
            .unwrap();
        assert!(failed.error.is_none());
        let res = failed.result.unwrap();
        assert_eq!(res["isError"], json!(true));
        assert!(res["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("192.0.2.5"));
        assert_eq!(res["_meta"]["error"], json!("execution_failed"));
    }

    #[tokio::test]
    async fn strict_and_graceful_lifecycle_plus_version_negotiation_and_ping() {
        let (base_server, _consent, _audit) = build_server();
        let strict = base_server.clone().with_strict_lifecycle(true);
        let ctx = make_ctx(&["net:read"]);

        // Graceful server allows tools/list immediately.
        let graceful_list = base_server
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
        assert!(graceful_list.result.is_some());

        // Strict server allows ping before init, rejects tools/list before handshake.
        let ping = strict
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(10)),
                    method: "ping".into(),
                    params: json!({}),
                },
            )
            .await
            .unwrap();
        assert_eq!(ping.result, Some(json!({})));

        let blocked_before_init = strict
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(11)),
                    method: "tools/list".into(),
                    params: json!({}),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            blocked_before_init.error.unwrap().code,
            SERVER_NOT_INITIALIZED_ERROR_CODE
        );

        // Negotiates 2024-11-05 when explicitly requested.
        let init_old = strict
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(12)),
                    method: "initialize".into(),
                    params: json!({ "protocolVersion": "2024-11-05" }),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            init_old.result.unwrap()["protocolVersion"],
            json!("2024-11-05")
        );
        assert!(!strict.is_initialized());

        // Still blocked until notifications/initialized arrives.
        let still_blocked = strict
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(13)),
                    method: "tools/list".into(),
                    params: json!({}),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            still_blocked.error.unwrap().code,
            SERVER_NOT_INITIALIZED_ERROR_CODE
        );

        // Send notifications/initialized -> no response, transitions to initialized.
        let note = strict
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: None,
                    method: "notifications/initialized".into(),
                    params: json!({}),
                },
            )
            .await;
        assert!(note.is_none());
        assert!(strict.is_initialized());

        // Now tools/list succeeds.
        let allowed = strict
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(14)),
                    method: "tools/list".into(),
                    params: json!({}),
                },
            )
            .await
            .unwrap();
        assert!(allowed.result.is_some());
    }

    #[tokio::test]
    async fn serve_io_enforces_jsonrpc_2_0_parsing_null_id_and_custom_line_limit() {
        let (server, _consent, _audit) = build_server();
        let ctx = make_ctx(&["ops:run"]);

        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (server_rx, server_tx) = tokio::io::split(server_stream);
        let mut client = TestClient::new(client_stream);

        let server_task = tokio::spawn(async move {
            let reader = BufReader::new(server_rx);
            server
                .serve_io_with_limit(&ctx, reader, server_tx, 512)
                .await
        });

        // Empty lines ignored.
        client.write_raw(b"\n  \r\n").await;

        // Invalid JSON -> -32700 Parse error.
        let parse_err = client.send_raw(b"{not valid json\n").await;
        assert_eq!(parse_err.id, Value::Null);
        assert_eq!(parse_err.error.unwrap().code, PARSE_ERROR_CODE);

        // Valid JSON but non-object -> -32600 Invalid Request (NOT -32700).
        let non_obj = client.send_raw(b"123\n").await;
        assert_eq!(non_obj.id, Value::Null);
        assert_eq!(non_obj.error.unwrap().code, INVALID_REQUEST_ERROR_CODE);

        // Non-string/number/null id -> -32600 Invalid Request.
        let bad_id = client
            .send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"ping\"}\n")
            .await;
        assert_eq!(bad_id.id, Value::Null);
        assert_eq!(bad_id.error.unwrap().code, INVALID_REQUEST_ERROR_CODE);

        // Invalid jsonrpc version on a notification (absent id) -> -32600 Invalid Request.
        let bad_note = client
            .send_raw(b"{\"jsonrpc\":\"1.0\",\"method\":\"notifications/initialized\"}\n")
            .await;
        assert_eq!(bad_note.id, Value::Null);
        assert_eq!(bad_note.error.unwrap().code, INVALID_REQUEST_ERROR_CODE);

        // Explicit `"id": null` IS a request (not a notification) and receives a response with id: null!
        let null_id = client
            .send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}\n")
            .await;
        assert_eq!(null_id.id, Value::Null);
        assert_eq!(null_id.result, Some(json!({})));

        // Valid notification (absent id) produces NO response; next request gets its own id back cleanly.
        client
            .write_raw(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await;

        // Oversized line exceeding custom limit (512) -> -32600 and stream recovers.
        let mut oversized = vec![b'a'; 600];
        oversized.push(b'\n');
        let too_big = client.send_raw(&oversized).await;
        assert_eq!(too_big.id, Value::Null);
        assert_eq!(too_big.error.unwrap().code, INVALID_REQUEST_ERROR_CODE);

        // Subsequent valid request succeeds after recovery.
        let ok = client
            .send_json(&json!({
                "jsonrpc": "2.0",
                "id": "req-ok",
                "method": "ping"
            }))
            .await;
        assert_eq!(ok.id, json!("req-ok"));
        assert_eq!(ok.result, Some(json!({})));

        client.close().await;
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn initialize_negotiates_supported_and_fallback_protocol_versions() {
        let (server, _consent, _audit) = build_server();
        let ctx = make_ctx(&["net:read"]);

        let v2024 = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(1)),
                    method: "initialize".into(),
                    params: json!({ "protocolVersion": "2024-11-05" }),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            v2024.result.unwrap()["protocolVersion"],
            json!("2024-11-05")
        );

        let v2025 = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(2)),
                    method: "initialize".into(),
                    params: json!({ "protocolVersion": "2025-03-26" }),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            v2025.result.unwrap()["protocolVersion"],
            json!("2025-03-26")
        );

        let unknown = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(3)),
                    method: "initialize".into(),
                    params: json!({ "protocolVersion": "2099-01-01" }),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            unknown.result.unwrap()["protocolVersion"],
            json!(MCP_PROTOCOL_VERSION)
        );
    }

    #[tokio::test]
    async fn tools_call_prefers_meta_consent_strips_legacy_and_rejects_malformed_inputs() {
        let (server, consent, _audit) = build_server();
        let ctx = make_ctx(&["ops:run"]);

        // Valid ticket in _meta.cordon_consent wins even if legacy _cordon_consent is also present
        // and legacy key is stripped before additionalProperties: false schema check!
        let valid_ticket = consent
            .issue(
                "health.ping",
                &json!({ "host": "192.0.2.50" }),
                "bob@example.com",
                Duration::seconds(30),
            )
            .unwrap();
        let resp = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(1)),
                    method: "tools/call".into(),
                    params: json!({
                        "name": "health.ping",
                        "arguments": {
                            "host": "192.0.2.50",
                            "_cordon_consent": { "ignored": true }
                        },
                        "_meta": { "cordon_consent": valid_ticket }
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            resp.result.unwrap()["structuredContent"]["pong"]["host"],
            json!("192.0.2.50")
        );

        // Missing tool name -> -32602.
        let no_name = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(2)),
                    method: "tools/call".into(),
                    params: json!({ "arguments": {} }),
                },
            )
            .await
            .unwrap();
        assert_eq!(no_name.error.unwrap().code, INVALID_PARAMS_ERROR_CODE);

        // Malformed _meta.cordon_consent -> -32602.
        let bad_ticket = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(3)),
                    method: "tools/call".into(),
                    params: json!({
                        "name": "health.ping",
                        "arguments": { "host": "192.0.2.50" },
                        "_meta": { "cordon_consent": "not-a-ticket" }
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(bad_ticket.error.unwrap().code, INVALID_PARAMS_ERROR_CODE);
    }

    #[tokio::test]
    async fn tools_call_denies_l3_and_insufficient_scopes_with_permission_denied() {
        let (server, _consent, _audit) = build_server();
        let ctx = make_ctx(&["net:read"]);

        let l3 = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(1)),
                    method: "tools/call".into(),
                    params: json!({ "name": "keys.export", "arguments": {} }),
                },
            )
            .await
            .unwrap();
        assert_eq!(l3.error.unwrap().code, PERMISSION_DENIED_ERROR_CODE);

        let no_scope = server
            .handle(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: Some(json!(2)),
                    method: "tools/call".into(),
                    params: json!({ "name": "admin.reset", "arguments": {} }),
                },
            )
            .await
            .unwrap();
        assert_eq!(no_scope.error.unwrap().code, PERMISSION_DENIED_ERROR_CODE);
    }

    #[tokio::test]
    async fn serve_io_rejects_invalid_utf8_non_structured_params_and_unknown_methods() {
        let (server, _consent, _audit) = build_server();
        let ctx = make_ctx(&["net:read"]);

        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (server_rx, server_tx) = tokio::io::split(server_stream);
        let mut client = TestClient::new(client_stream);

        let server_task = tokio::spawn(async move {
            let reader = BufReader::new(server_rx);
            server.serve_io(&ctx, reader, server_tx).await
        });

        // Invalid UTF-8 bytes -> -32700 Parse error.
        let bad_utf8 = client.send_raw(&[0xFF, 0xFE, b'\n']).await;
        assert_eq!(bad_utf8.id, Value::Null);
        assert_eq!(bad_utf8.error.unwrap().code, PARSE_ERROR_CODE);

        // Primitive params -> -32600 Invalid Request.
        let bad_params = client
            .send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"params\":42}\n")
            .await;
        assert_eq!(bad_params.id, json!(7));
        assert_eq!(bad_params.error.unwrap().code, INVALID_REQUEST_ERROR_CODE);

        // Missing method -> -32600 Invalid Request.
        let no_method = client.send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":8}\n").await;
        assert_eq!(no_method.id, json!(8));
        assert_eq!(no_method.error.unwrap().code, INVALID_REQUEST_ERROR_CODE);

        // Unknown RPC method -> -32601 Method not found.
        let unknown_method = client
            .send_json(&json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/unknown"
            }))
            .await;
        assert_eq!(unknown_method.id, json!(9));
        assert_eq!(
            unknown_method.error.unwrap().code,
            METHOD_NOT_FOUND_ERROR_CODE
        );

        client.close().await;
        server_task.await.unwrap().unwrap();
    }
}
