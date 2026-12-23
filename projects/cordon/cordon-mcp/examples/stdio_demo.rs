//! Runnable Cordon MCP stdio server and self-test demo.
//!
//! Usage:
//! - Self-test over in-memory duplex transport:
//!   `cargo run -p cordon-mcp --example stdio_demo -- --self-test`
//! - Live JSON-RPC 2.0 MCP server over stdin/stdout:
//!   `cargo run -p cordon-mcp --example stdio_demo`

use std::collections::BTreeSet;
use std::env;
use std::error::Error;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Duration;
use cordon_core::{
    ActionDescriptor, ActionHandler, ActionRegistry, AgentIdentity, AuditLog, ConsentAuthority,
    ConsentChallenge, ExecutionContext, Principal, RiskTier,
};
use cordon_mcp::{
    JsonRpcResponse, McpServer, CONSENT_REQUIRED_ERROR_CODE, MCP_PROTOCOL_VERSION,
    PERMISSION_DENIED_ERROR_CODE,
};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct InspectLinksAction;

#[async_trait]
impl ActionHandler for InspectLinksAction {
    fn descriptor(&self) -> ActionDescriptor {
        ActionDescriptor {
            name: "net.inspect_links".into(),
            description: "Inspect network interfaces and active route summaries".into(),
            risk_tier: RiskTier::L0ReadOnly,
            required_scopes: vec!["net:read".into()],
            input_schema: json!({
                "type": "object",
                "properties": {
                    "include_metrics": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
        let include_metrics = params
            .get("include_metrics")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let metric = if include_metrics {
            Value::from(10)
        } else {
            Value::Null
        };
        Ok(json!({
            "interfaces": [
                {
                    "name": "eth0",
                    "address": "192.0.2.10",
                    "gateway": "192.0.2.1",
                    "status": "up",
                    "metric": metric
                }
            ],
            "probe_host": "verify.example.com"
        }))
    }
}

struct ApplySplitRouteAction;

#[async_trait]
impl ActionHandler for ApplySplitRouteAction {
    fn descriptor(&self) -> ActionDescriptor {
        ActionDescriptor {
            name: "net.apply_split_route".into(),
            description: "Apply a scoped split-tunnel route prefix".into(),
            risk_tier: RiskTier::L2HumanConsent,
            required_scopes: vec!["net:write".into()],
            input_schema: json!({
                "type": "object",
                "required": ["prefix", "next_hop"],
                "properties": {
                    "prefix": { "type": "string" },
                    "next_hop": { "type": "string" }
                },
                "additionalProperties": false
            }),
        }
    }

    async fn execute(&self, _ctx: &ExecutionContext, params: Value) -> Result<Value, String> {
        let prefix = params
            .get("prefix")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required 'prefix' string".to_string())?;
        let next_hop = params
            .get("next_hop")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required 'next_hop' string".to_string())?;
        Ok(json!({
            "applied": true,
            "prefix": prefix,
            "next_hop": next_hop,
            "mode": "split_tunnel"
        }))
    }
}

struct ExportRawKeysAction;

#[async_trait]
impl ActionHandler for ExportRawKeysAction {
    fn descriptor(&self) -> ActionDescriptor {
        ActionDescriptor {
            name: "keys.export_raw".into(),
            description: "Export raw device private keys (hard-forbidden)".into(),
            risk_tier: RiskTier::L3Forbidden,
            required_scopes: vec![],
            input_schema: json!({ "type": "object" }),
        }
    }

    async fn execute(&self, _ctx: &ExecutionContext, _params: Value) -> Result<Value, String> {
        Err("L3 forbidden action must never execute".into())
    }
}

struct RpcClient {
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    lines: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
}

impl RpcClient {
    fn new(stream: tokio::io::DuplexStream) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            writer: write_half,
            lines: BufReader::new(read_half),
        }
    }

    async fn notify(&mut self, payload: &Value) -> Result<(), Box<dyn Error>> {
        let mut wire = serde_json::to_vec(payload)?;
        wire.push(b'\n');
        self.writer.write_all(&wire).await?;
        self.writer.flush().await?;
        Ok(())
    }

    async fn call(&mut self, request: &Value) -> Result<JsonRpcResponse, Box<dyn Error>> {
        self.notify(request).await?;
        let mut line = String::new();
        let read = self.lines.read_line(&mut line).await?;
        if read == 0 {
            return Err("unexpected EOF while awaiting JSON-RPC response".into());
        }
        let response: JsonRpcResponse = serde_json::from_str(line.trim())?;
        Ok(response)
    }

    async fn close(mut self) -> Result<(), Box<dyn Error>> {
        self.writer.shutdown().await?;
        Ok(())
    }
}

type DemoServer = (McpServer, Arc<ConsentAuthority>, Arc<AuditLog>);

fn build_demo_server() -> Result<DemoServer, Box<dyn Error>> {
    let consent = Arc::new(ConsentAuthority::generate());
    let audit = Arc::new(AuditLog::new());
    let mut registry = ActionRegistry::new(Arc::clone(&consent), Arc::clone(&audit));
    registry.register(Arc::new(InspectLinksAction))?;
    registry.register(Arc::new(ApplySplitRouteAction))?;
    registry.register(Arc::new(ExportRawKeysAction))?;
    let server = McpServer::new("cordon-stdio-demo", "0.1.0", Arc::new(registry))
        .with_strict_lifecycle(true);
    Ok((server, consent, audit))
}

fn demo_context() -> ExecutionContext {
    let scopes = BTreeSet::from(["net:read".to_string(), "net:write".to_string()]);
    ExecutionContext {
        principal: Principal {
            id: "alice@example.com".into(),
            scopes: scopes.clone(),
            device_fingerprint: Some("demo-workstation-01".into()),
        },
        agent: Some(AgentIdentity {
            id: "ops-assistant".into(),
            allowed_scopes: scopes,
        }),
    }
}

async fn run_self_test(
    server: McpServer,
    consent: Arc<ConsentAuthority>,
    audit: Arc<AuditLog>,
    ctx: ExecutionContext,
) -> Result<(), Box<dyn Error>> {
    let (client_stream, server_stream) = tokio::io::duplex(4096);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let mut client = RpcClient::new(client_stream);

    let server_ctx = ctx.clone();
    let server_task = tokio::spawn(async move {
        let reader = BufReader::new(server_read);
        server.serve_io(&server_ctx, reader, server_write).await
    });

    // 1. MCP initialize + initialized notification + ping
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
    });
    let init_resp = client.call(&init_req).await?;
    let init_result = init_resp.result.ok_or("initialize returned no result")?;
    let version = init_result["protocolVersion"]
        .as_str()
        .ok_or("missing protocolVersion")?;
    if version != MCP_PROTOCOL_VERSION {
        return Err(format!("unexpected protocolVersion: {version}").into());
    }
    client
        .notify(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .await?;
    let ping_resp = client
        .call(&json!({ "jsonrpc": "2.0", "id": "ping-1", "method": "ping" }))
        .await?;
    if ping_resp.result != Some(json!({})) {
        return Err("ping returned unexpected payload".into());
    }
    println!("[1/6] initialize + ping -> protocolVersion={version}");

    // 2. Discover authorized tools (L3 keys.export_raw is filtered out for zero disclosure)
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    let list_resp = client.call(&list_req).await?;
    let list_result = list_resp.result.ok_or("tools/list returned no result")?;
    let tools = list_result["tools"]
        .as_array()
        .ok_or("tools/list missing tools array")?;
    if tools.len() != 2 {
        return Err(format!(
            "expected 2 authorized tools (L3 filtered), got {}",
            tools.len()
        )
        .into());
    }
    println!(
        "[2/6] tools/list -> {} authorized tools exposed (L3 filtered)",
        tools.len()
    );

    // 3. L0 read-only action succeeds automatically within effective scope
    let l0_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "net.inspect_links",
            "arguments": { "include_metrics": true }
        }
    });
    let l0_resp = client.call(&l0_req).await?;
    let l0_result = l0_resp.result.ok_or("L0 net.inspect_links failed")?;
    let l0_seq = l0_result["_meta"]["auditSeq"]
        .as_u64()
        .ok_or("missing _meta.auditSeq for L0 call")?;
    println!("[3/6] L0 net.inspect_links -> allowed (audit_seq={l0_seq})");

    // 4. L2 action without consent ticket returns a signed-consent challenge
    let l2_params = json!({
        "prefix": "198.51.100.0/24",
        "next_hop": "192.0.2.1"
    });
    let l2_challenge_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "net.apply_split_route",
            "arguments": l2_params
        }
    });
    let l2_blocked = client.call(&l2_challenge_req).await?;
    let l2_err = l2_blocked.error.ok_or("expected L2 consent challenge")?;
    if l2_err.code != CONSENT_REQUIRED_ERROR_CODE {
        return Err(format!(
            "expected {CONSENT_REQUIRED_ERROR_CODE}, got {}",
            l2_err.code
        )
        .into());
    }
    let challenge_val = l2_err.data.ok_or("missing ConsentChallenge payload")?;
    let challenge: ConsentChallenge = serde_json::from_value(challenge_val)?;
    let digest: String = challenge.params_digest.chars().take(16).collect();
    println!(
        "[4/6] L2 challenge: net.apply_split_route (code={}, sha256={digest}...)",
        l2_err.code
    );

    // 5. Human signs a single-use Ed25519 ConsentTicket bound to exact parameters & agent
    let ticket = consent.issue_for_agent(
        &challenge.action,
        &l2_params,
        &ctx.principal.id,
        challenge.agent_id,
        Duration::seconds(60),
    )?;
    let nonce = ticket.nonce;
    let l2_approved_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "net.apply_split_route",
            "arguments": l2_params,
            "_meta": {
                "cordon_consent": ticket
            }
        }
    });
    let l2_ok = client.call(&l2_approved_req).await?;
    let l2_result = l2_ok.result.ok_or("signed L2 call was rejected")?;
    let applied = l2_result["structuredContent"]["applied"]
        .as_bool()
        .unwrap_or(false);
    if !applied {
        return Err("expected applied=true from net.apply_split_route".into());
    }
    let l2_seq = l2_result["_meta"]["auditSeq"]
        .as_u64()
        .ok_or("missing _meta.auditSeq for L2 call")?;
    println!(
        "[5/6] L2 signed & allowed via _meta.cordon_consent (nonce={nonce}, audit_seq={l2_seq})"
    );

    // 6. L3 forbidden action is always hard-denied even if invoked directly by name
    let l3_req = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "keys.export_raw",
            "arguments": {}
        }
    });
    let l3_resp = client.call(&l3_req).await?;
    let l3_err = l3_resp.error.ok_or("expected L3 hard-deny error")?;
    if l3_err.code != PERMISSION_DENIED_ERROR_CODE {
        return Err(format!(
            "expected {PERMISSION_DENIED_ERROR_CODE}, got {}",
            l3_err.code
        )
        .into());
    }
    println!(
        "[6/6] L3 keys.export_raw -> hard-denied (code={})",
        l3_err.code
    );

    // Clean EOF shutdown and tamper-evident audit chain verification
    client.close().await?;
    server_task.await??;

    let entries = audit.entries()?;
    let chain_valid = audit.verify_chain()?;
    if !chain_valid {
        return Err("audit log hash chain verification failed".into());
    }
    if entries.len() != 4 {
        return Err(format!("expected 4 audit entries, got {}", entries.len()).into());
    }
    println!(
        "Audit chain verified: {} entries, intact={chain_valid}",
        entries.len()
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let (server, consent, audit) = build_demo_server()?;
    let ctx = demo_context();

    match args.as_slice() {
        [] => {
            let vk = consent.verifying_key_hex();
            eprintln!("cordon-stdio-demo ready on stdin/stdout (consent key: {vk})");
            eprintln!("Tip: run with --self-test for an in-process JSON-RPC walkthrough.");
            server.serve_stdio(&ctx).await?;
            Ok(())
        }
        [flag] if flag == "--self-test" => run_self_test(server, consent, audit, ctx).await,
        [flag] if flag == "--help" || flag == "-h" => {
            eprintln!("Usage: stdio_demo [--self-test]");
            eprintln!("  (no flags)   Serve MCP JSON-RPC 2.0 over stdin/stdout");
            eprintln!("  --self-test  Run an in-process duplex L0/L2/L3 + audit walkthrough");
            Ok(())
        }
        _ => Err("usage: stdio_demo [--self-test]".into()),
    }
}
