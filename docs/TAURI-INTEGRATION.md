# Integrating Cordon with Tauri 2

This guide shows how to wire [`cordon-tauri-bridge`](../projects/cordon/cordon-tauri-bridge) into a Tauri 2 desktop application so both UI controls and AI agents share one zero-trust `cordon-core` action bus while keeping Ed25519 signing keys and authoritative request payloads strictly inside Rust.

## Why `cordon-tauri-bridge` Is Pure Rust

`cordon-tauri-bridge` intentionally has **zero** `tauri`, GTK, or WebKit dependencies:

- Your action handlers, risk policy, and HITL consent flows compile and run in headless CI without native desktop libraries.
- Only the thin `#[tauri::command]` shell inside your desktop app crate depends on `tauri`.
- Ed25519 signing keys (`ConsentAuthority`) and original `(ExecutionContext, action, params)` payloads never cross into the WebView, so a compromised frontend cannot forge consent tickets or silently swap parameters on approval.

## Trust Boundary

```text
React / TypeScript WebView (untrusted UI boundary)
  │  invoke("cordon_invoke", { action, params })
  │  listen("cordon://consent-requested", ...)
  │  invoke("cordon_resolve_consent", { decision: { requestId, approved } })
  ▼
Thin #[tauri::command] handlers (reads authenticated principal from Rust SessionState)
  ▼
TauriCordonBridge (stores pending ctx + action + params in Rust; mints single-use Ed25519 ticket)
  ▼
cordon-core (ActionRegistry -> RiskTier L0..L3 -> ConsentAuthority -> SHA-256 AuditLog)
```

## 1. Add Dependencies to Your Tauri App (`src-tauri/Cargo.toml`)

```toml
[dependencies]
cordon-core = "0.1"
cordon-tauri-bridge = "0.1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tauri = { version = "2", features = [] }
```

## 2. Wire `TauriCordonBridge` into `tauri::State` (`src-tauri/src/lib.rs`)

Always derive the active `ExecutionContext` and `approver_id` from Rust-owned session state — never trust a `principalId` supplied by the WebView.

```rust
use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use cordon_core::{
    ActionDescriptor, ActionRegistry, ActionResponse, AuditEntry, AuditLog, ConsentAuthority,
    ExecutionContext, Principal,
};
use cordon_tauri_bridge::{
    BridgeError, ConsentDecisionRequest, InvokeOutcome, TauriCordonBridge,
    CONSENT_REQUESTED_EVENT,
};
use serde_json::Value;
use tauri::{AppHandle, Emitter, State};

/// Authenticated desktop session managed exclusively in Rust.
struct SessionState(RwLock<ExecutionContext>);

impl SessionState {
    fn current_context(&self) -> Result<ExecutionContext, BridgeError> {
        self.0
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| BridgeError::Internal("session lock poisoned".into()))
    }
}

#[tauri::command]
fn cordon_list_actions(bridge: State<'_, TauriCordonBridge>) -> Vec<ActionDescriptor> {
    bridge.list_actions()
}

#[tauri::command]
async fn cordon_invoke(
    app: AppHandle,
    bridge: State<'_, TauriCordonBridge>,
    session: State<'_, SessionState>,
    action: String,
    params: Value,
) -> Result<InvokeOutcome, BridgeError> {
    let ctx = session.current_context()?;
    let outcome = bridge.invoke(&ctx, action, params).await?;
    if let InvokeOutcome::ConsentRequired { ref prompt } = outcome {
        if let Err(err) = app.emit(CONSENT_REQUESTED_EVENT, prompt) {
            return Err(BridgeError::Internal(format!(
                "failed to emit consent event: {err}"
            )));
        }
    }
    Ok(outcome)
}

#[tauri::command]
async fn cordon_resolve_consent(
    bridge: State<'_, TauriCordonBridge>,
    session: State<'_, SessionState>,
    decision: ConsentDecisionRequest,
) -> Result<Option<ActionResponse>, BridgeError> {
    let ctx = session.current_context()?;
    bridge.resolve_consent(decision, &ctx.principal.id).await
}

#[tauri::command]
fn cordon_audit_log(
    bridge: State<'_, TauriCordonBridge>,
) -> Result<Vec<AuditEntry>, BridgeError> {
    bridge.audit_entries()
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let consent = Arc::new(ConsentAuthority::generate());
    let audit = Arc::new(AuditLog::new());
    let mut registry = ActionRegistry::new(Arc::clone(&consent), audit);

    // Register your L0/L1/L2/L3 ActionHandler implementations here:
    // registry.register(Arc::new(NetInspectHandler));
    // registry.register(Arc::new(NetRepairHandler));

    let bridge = TauriCordonBridge::new(Arc::new(registry), consent);
    let session = SessionState(RwLock::new(ExecutionContext {
        principal: Principal {
            id: "alice@example.com".into(),
            scopes: BTreeSet::from(["net:read".into(), "net:write".into()]),
            device_fingerprint: Some("workstation-01".into()),
        },
        agent: None,
    }));

    tauri::Builder::default()
        .manage(bridge)
        .manage(session)
        .invoke_handler(tauri::generate_handler![
            cordon_list_actions,
            cordon_invoke,
            cordon_resolve_consent,
            cordon_audit_log,
        ])
        .run(tauri::generate_context!())?;

    Ok(())
}
```

## 3. TypeScript IPC Types (`src/cordon.ts`)

`cordon-tauri-bridge` DTOs serialize as `camelCase`, while core structs returned directly from `cordon-core` (`ActionDescriptor`, `ActionResponse`, `AuditEntry`) serialize as `snake_case`.

```ts
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export const CONSENT_REQUESTED_EVENT = "cordon://consent-requested";

export type RiskTier =
  | "l0_read_only"
  | "l1_reversible_draft"
  | "l2_human_consent"
  | "l3_forbidden";

export interface ActionDescriptor {
  name: string;
  description: string;
  risk_tier: RiskTier;
  required_scopes: string[];
  input_schema: Record<string, unknown>;
}

export interface PendingConsent {
  requestId: string;
  action: string;
  summary: string;
  paramsPreview: unknown;
  paramsDigest: string;
  principalId: string;
  createdAt: string;
  expiresAt: string;
}

export type InvokeOutcome =
  | {
      status: "completed";
      output: unknown;
      auditSeq: number;
      auditHash: string;
    }
  | {
      status: "consentRequired";
      prompt: PendingConsent;
    };

export interface ConsentDecisionRequest {
  requestId: string;
  approved: boolean;
}

export interface ActionResponse {
  output: unknown;
  audit_seq: number;
  audit_hash: string;
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  actor: string;
  action: string;
  risk_tier: RiskTier;
  params_digest: string;
  consent_nonce: string | null;
  outcome:
    | "allowed"
    | "consent_required"
    | { denied: { reason: string } }
    | { failed: { error: string } };
  prev_hash: string;
  entry_hash: string;
}

export function listActions(): Promise<ActionDescriptor[]> {
  return invoke<ActionDescriptor[]>("cordon_list_actions");
}

export function invokeAction(
  action: string,
  params: Record<string, unknown>,
): Promise<InvokeOutcome> {
  return invoke<InvokeOutcome>("cordon_invoke", { action, params });
}

export function resolveConsent(
  decision: ConsentDecisionRequest,
): Promise<ActionResponse | null> {
  return invoke<ActionResponse | null>("cordon_resolve_consent", { decision });
}

export function fetchAuditLog(): Promise<AuditEntry[]> {
  return invoke<AuditEntry[]>("cordon_audit_log");
}

export function onConsentRequested(
  handler: (prompt: PendingConsent) => void,
): Promise<UnlistenFn> {
  return listen<PendingConsent>(CONSENT_REQUESTED_EVENT, (event) => {
    handler(event.payload);
  });
}
```

## 4. React Consent Dialog & Action Trigger (`src/ConsentDialog.tsx`)

```tsx
import { useEffect, useState } from "react";
import {
  invokeAction,
  onConsentRequested,
  resolveConsent,
  type PendingConsent,
} from "./cordon";

export function NetworkRepairPanel() {
  const [pending, setPending] = useState<PendingConsent | null>(null);
  const [status, setStatus] = useState<string>("Idle");

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onConsentRequested((prompt) => {
      setPending(prompt);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, []);

  async function handleRepairClick() {
    setStatus("Invoking net.repair...");
    const outcome = await invokeAction("net.repair", {
      target: "198.51.100.10",
      mode: "split",
    });

    if (outcome.status === "completed") {
      setStatus(`Completed (audit #${outcome.auditSeq})`);
    } else {
      setPending(outcome.prompt);
      setStatus("Awaiting explicit user approval");
    }
  }

  async function handleDecision(approved: boolean) {
    if (!pending) return;
    const response = await resolveConsent({
      requestId: pending.requestId,
      approved,
    });
    setPending(null);
    setStatus(
      response
        ? `Approved and executed (audit #${response.audit_seq})`
        : "Rejected by user",
    );
  }

  return (
    <section>
      <button type="button" onClick={() => void handleRepairClick()}>
        Repair Split Route (198.51.100.10)
      </button>
      <p>{status}</p>

      {pending && (
        <div role="dialog" aria-modal="true">
          <h3>Approve Sensitive Action: {pending.action}</h3>
          <p>{pending.summary}</p>
          <p>Principal: {pending.principalId}</p>
          <p>SHA-256 Digest: {pending.paramsDigest}</p>
          <pre>{JSON.stringify(pending.paramsPreview, null, 2)}</pre>
          <button type="button" onClick={() => void handleDecision(false)}>
            Reject
          </button>
          <button type="button" onClick={() => void handleDecision(true)}>
            Approve &amp; Execute
          </button>
        </div>
      )}
    </section>
  );
}
```

## Security Checklist for Tauri 2 Deployments

- **Server-side identity**: Always read `ExecutionContext` and `approver_id` from Rust session state, never from WebView command arguments.
- **No key exposure**: Never serialize or return `ConsentAuthority` keys or raw `ConsentTicket` signatures to the WebView unless a separate external client (such as an MCP peer) explicitly requires a ticket.
- **Single-use & bounded TTL**: Pending prompts expire automatically (`TauriCordonBridge::with_ttl`) and are consumed on first valid resolution.
- **Tamper-evident audit**: Periodically call `bridge.verify_audit_chain()` or export `cordon_audit_log` to verify end-to-end SHA-256 hash chain integrity.
