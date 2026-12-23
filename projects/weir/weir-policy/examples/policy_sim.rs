//! Weir Policy split-tunnel routing simulator.
//!
//! Run with:
//! `cargo run -p weir-policy --example policy_sim`

use std::error::Error;
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use weir_policy::{evaluate, AdapterInfo, DecisionOutcome, NetworkDecision};
use weir_policy::{PolicyError, PrefixProbe, ProbeReport, SplitPolicy};

fn physical_adapter(index: u32, ip: Ipv4Addr, gw: Ipv4Addr, metric: u32) -> AdapterInfo {
    AdapterInfo {
        index,
        ip,
        gateway: Some(gw),
        metric,
        is_physical: true,
        is_up: true,
    }
}

fn print_outcome(label: &str, outcome: &DecisionOutcome) {
    let adapter_desc = match &outcome.primary_adapter {
        Some(adapter) => {
            let idx = adapter.index;
            let ip = adapter.ip;
            let metric = adapter.metric;
            format!("if#{idx} ({ip}, metric {metric})")
        }
        None => "none".to_string(),
    };
    let decision = &outcome.decision;
    println!("\n[{label}]");
    println!("  decision        : {decision:?}");
    println!("  primary_adapter : {adapter_desc}");
    if outcome.split_routes.is_empty() {
        println!("  split_routes    : (none)");
    } else {
        let mut routes = Vec::with_capacity(outcome.split_routes.len());
        for route in &outcome.split_routes {
            routes.push(route.to_string());
        }
        let joined = routes.join(", ");
        println!("  split_routes    : {joined}");
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    // Validate a strict split-tunnel policy using RFC 5737 / RFC 2606 placeholders.
    let prefix_a: Ipv4Net = "198.51.100.0/24".parse()?;
    let prefix_b: Ipv4Net = "203.0.113.0/24".parse()?;
    let tunnel_pool: Ipv4Net = "192.0.2.0/24".parse()?;
    let allowed = vec![prefix_a, prefix_b];
    let probe_host = "verify.example.com";
    let policy = SplitPolicy::new(allowed, tunnel_pool, probe_host, 443)?;

    let host = &policy.probe_host;
    let port = policy.probe_port;
    println!("Validated SplitPolicy:");
    println!("  allowed_prefixes : {prefix_a}, {prefix_b}");
    println!("  tunnel_pool      : {tunnel_pool}");
    println!("  probe_endpoint   : {host}:{port}");

    // Confirm default-route hijacking (0.0.0.0/0) and special-use CIDRs are rejected.
    let default_route: Ipv4Net = "0.0.0.0/0".parse()?;
    let rejected = SplitPolicy::new(vec![default_route], tunnel_pool, probe_host, 443);
    match rejected {
        Err(err) => {
            if err != PolicyError::DefaultRouteForbidden {
                let msg = format!("unexpected policy validation error: {err}");
                return Err(msg.into());
            }
            println!("  default_route    : rejected cleanly ({err})");
        }
        Ok(_) => {
            let msg = "default route 0.0.0.0/0 unexpectedly accepted";
            return Err(msg.into());
        }
    }

    let link_local: Ipv4Net = "169.254.0.0/16".parse()?;
    match SplitPolicy::new(vec![link_local], tunnel_pool, probe_host, 443) {
        Err(PolicyError::ReservedPrefixForbidden(p)) => {
            println!("  reserved_cidr    : rejected cleanly ({p})");
        }
        other => {
            let msg = format!("expected ReservedPrefixForbidden for {link_local}, got {other:?}");
            return Err(msg.into());
        }
    }

    // Scenario 1: Verified office network with all allowed prefixes directly reachable.
    let office_ip = Ipv4Addr::new(198, 51, 100, 25);
    let office_gw = Ipv4Addr::new(198, 51, 100, 1);
    let office_adapters = [physical_adapter(2, office_ip, office_gw, 10)];
    let office_probe = ProbeReport {
        prefix_probes: vec![
            PrefixProbe {
                prefix: prefix_a,
                reachable: true,
            },
            PrefixProbe {
                prefix: prefix_b,
                reachable: true,
            },
        ],
        office_tls_verified: true,
        conflicting_tunnel: None,
    };
    let office_outcome = evaluate(&policy, &office_adapters, &office_probe)?;
    if office_outcome.decision != NetworkDecision::DirectOffice {
        let msg = "expected DirectOffice decision in scenario 1";
        return Err(msg.into());
    }
    print_outcome("Scenario 1: Office Direct", &office_outcome);

    // Scenario 2: Off-premises host with two physical uplinks -> deterministic split-tunnel VPN.
    let wifi_ip = Ipv4Addr::new(203, 0, 113, 70);
    let eth_ip = Ipv4Addr::new(203, 0, 113, 44);
    let remote_gw = Ipv4Addr::new(203, 0, 113, 1);
    let remote_adapters = [
        physical_adapter(7, wifi_ip, remote_gw, 25),
        physical_adapter(4, eth_ip, remote_gw, 15),
    ];
    let remote_probe = ProbeReport {
        prefix_probes: Vec::new(),
        office_tls_verified: false,
        conflicting_tunnel: None,
    };
    let remote_outcome = evaluate(&policy, &remote_adapters, &remote_probe)?;
    if remote_outcome.decision != NetworkDecision::SplitTunnelVpn {
        let msg = "expected SplitTunnelVpn decision in scenario 2";
        return Err(msg.into());
    }
    let remote_label = "Scenario 2: Remote Split-Tunnel VPN";
    print_outcome(remote_label, &remote_outcome);

    // Scenario 3: Conflicting tunnel already active on the host.
    let conflict_ip = Ipv4Addr::new(203, 0, 113, 50);
    let conflict_adapters = [physical_adapter(3, conflict_ip, remote_gw, 15)];
    let conflict_probe = ProbeReport {
        prefix_probes: Vec::new(),
        office_tls_verified: false,
        conflicting_tunnel: Some("utun9 already active".to_string()),
    };
    let conflict_outcome = evaluate(&policy, &conflict_adapters, &conflict_probe)?;
    let decision = &conflict_outcome.decision;
    if !matches!(decision, NetworkDecision::Conflict { .. }) {
        let msg = "expected Conflict decision in scenario 3";
        return Err(msg.into());
    }
    let conflict_label = "Scenario 3: Conflicting Tunnel Detected";
    print_outcome(conflict_label, &conflict_outcome);

    Ok(())
}
