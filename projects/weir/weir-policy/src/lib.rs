//! Weir Policy: pure, IO-free zero-trust split-tunnel routing decision engine.
//!
//! Validates split-tunnel prefix policies (strictly forbidding `0.0.0.0/0`),
//! orders physical uplink adapters deterministically, and maps probe observations
//! into an explicit [`NetworkDecision`] state machine.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Validation errors raised by [`SplitPolicy`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("split policy must declare at least one allowed prefix")]
    EmptyAllowedPrefixes,
    #[error("default route 0.0.0.0/0 is forbidden in split-tunnel policy")]
    DefaultRouteForbidden,
    #[error("prefix {0} must be in canonical network form (host bits zeroed)")]
    NonCanonicalPrefix(Ipv4Net),
    #[error("duplicate allowed prefix: {0}")]
    DuplicateAllowedPrefix(Ipv4Net),
    #[error("tunnel pool {0} is too small (prefix length must be <= 30)")]
    TunnelPoolTooSmall(Ipv4Net),
    #[error("allowed prefix {prefix} overlaps tunnel pool {tunnel_pool}")]
    TunnelPoolOverlap {
        prefix: Ipv4Net,
        tunnel_pool: Ipv4Net,
    },
    #[error("probe endpoint host must not be empty")]
    EmptyProbeHost,
    #[error("probe endpoint port must be non-zero")]
    InvalidProbePort,
}

/// Declarative split-tunnel policy restricting routed prefixes and tunnel pool bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitPolicy {
    pub allowed_prefixes: Vec<Ipv4Net>,
    pub tunnel_pool: Ipv4Net,
    pub probe_host: String,
    pub probe_port: u16,
}

impl SplitPolicy {
    /// Creates and validates a [`SplitPolicy`].
    pub fn new(
        allowed_prefixes: Vec<Ipv4Net>,
        tunnel_pool: Ipv4Net,
        probe_host: impl Into<String>,
        probe_port: u16,
    ) -> Result<Self, PolicyError> {
        let policy = Self {
            allowed_prefixes,
            tunnel_pool,
            probe_host: probe_host.into(),
            probe_port,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates all split-tunnel safety invariants.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.allowed_prefixes.is_empty() {
            return Err(PolicyError::EmptyAllowedPrefixes);
        }
        if self.tunnel_pool.prefix_len() == 0 {
            return Err(PolicyError::DefaultRouteForbidden);
        }
        if self.tunnel_pool != self.tunnel_pool.trunc() {
            return Err(PolicyError::NonCanonicalPrefix(self.tunnel_pool));
        }
        if self.tunnel_pool.prefix_len() > 30 {
            return Err(PolicyError::TunnelPoolTooSmall(self.tunnel_pool));
        }

        let mut seen = BTreeSet::new();
        for prefix in &self.allowed_prefixes {
            if prefix.prefix_len() == 0 {
                return Err(PolicyError::DefaultRouteForbidden);
            }
            if *prefix != prefix.trunc() {
                return Err(PolicyError::NonCanonicalPrefix(*prefix));
            }
            if !seen.insert(*prefix) {
                return Err(PolicyError::DuplicateAllowedPrefix(*prefix));
            }
            if prefixes_overlap(*prefix, self.tunnel_pool) {
                return Err(PolicyError::TunnelPoolOverlap {
                    prefix: *prefix,
                    tunnel_pool: self.tunnel_pool,
                });
            }
        }

        if self.probe_host.trim().is_empty() {
            return Err(PolicyError::EmptyProbeHost);
        }
        if self.probe_port == 0 {
            return Err(PolicyError::InvalidProbePort);
        }

        Ok(())
    }

    /// Returns `true` only if `candidate` is non-default and covered by an allowed split prefix.
    pub fn is_route_allowed(&self, candidate: Ipv4Net) -> bool {
        if candidate.prefix_len() == 0 {
            return false;
        }
        let canonical = candidate.trunc();
        for allowed in &self.allowed_prefixes {
            if allowed.contains(&canonical) {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `ip` belongs to at least one allowed split prefix.
    pub fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        for allowed in &self.allowed_prefixes {
            if allowed.contains(&ip) {
                return true;
            }
        }
        false
    }
}

/// Returns `true` if two IPv4 CIDR prefixes share any address.
pub fn prefixes_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b) || b.contains(&a)
}

/// Snapshot of a host network interface inspected by the policy engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub index: u32,
    pub ip: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
    pub is_physical: bool,
    pub is_up: bool,
}

impl AdapterInfo {
    /// Returns `true` if this adapter is an active physical uplink with a usable IP and gateway.
    pub fn is_usable_physical(&self) -> bool {
        if !self.is_physical || !self.is_up {
            return false;
        }
        if self.ip.is_unspecified() || self.ip.is_loopback() {
            return false;
        }
        let Some(gateway) = self.gateway else {
            return false;
        };
        !gateway.is_unspecified() && !gateway.is_loopback()
    }
}

/// Returns usable physical adapters sorted deterministically by `(metric, index, ip)`.
pub fn ordered_physical_adapters(adapters: &[AdapterInfo]) -> Vec<&AdapterInfo> {
    let mut physical: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|adapter| adapter.is_usable_physical())
        .collect();
    physical.sort_by_key(|adapter| (adapter.metric, adapter.index, adapter.ip));
    physical
}

/// Selects the highest-priority usable physical adapter, if any exists.
pub fn select_primary_physical_adapter(adapters: &[AdapterInfo]) -> Option<&AdapterInfo> {
    ordered_physical_adapters(adapters).into_iter().next()
}

/// Direct reachability probe observation for a single prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixProbe {
    pub prefix: Ipv4Net,
    pub reachable: bool,
}

/// Probe report consumed by Weir's pure split-tunnel decision engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub prefix_probes: Vec<PrefixProbe>,
    pub office_tls_verified: bool,
    pub conflicting_tunnel: Option<String>,
}

impl ProbeReport {
    /// Returns `true` only if `prefix` was confirmed reachable with no failing observation.
    pub fn is_prefix_reachable(&self, prefix: Ipv4Net) -> bool {
        let target = prefix.trunc();
        let mut seen_reachable = false;
        for entry in &self.prefix_probes {
            if entry.prefix.trunc() == target {
                if !entry.reachable {
                    return false;
                }
                seen_reachable = true;
            }
        }
        seen_reachable
    }
}

/// Routing state computed by Weir's pure split-tunnel decision state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkDecision {
    /// Verified office network with all policy prefixes directly reachable.
    DirectOffice,
    /// Off-premises with a healthy physical uplink; activate split tunnel for policy prefixes.
    SplitTunnelVpn,
    /// Conflicting existing tunnel or local subnet overlap prevents safe split tunneling.
    Conflict { detail: String },
    /// Office TLS endpoint verified, but one or more allowed prefixes are unreachable directly.
    DirectError { failed_prefixes: Vec<Ipv4Net> },
    /// No usable physical network adapter with a valid IP and gateway is available.
    Offline,
}

/// Complete evaluation result pairing [`NetworkDecision`] with selected uplink and routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionOutcome {
    pub decision: NetworkDecision,
    pub primary_adapter: Option<AdapterInfo>,
    pub split_routes: Vec<Ipv4Net>,
}

/// Evaluates policy, adapters, and probe observations into a deterministic routing outcome.
pub fn evaluate(
    policy: &SplitPolicy,
    adapters: &[AdapterInfo],
    probe: &ProbeReport,
) -> Result<DecisionOutcome, PolicyError> {
    policy.validate()?;

    let Some(primary) = select_primary_physical_adapter(adapters) else {
        return Ok(DecisionOutcome {
            decision: NetworkDecision::Offline,
            primary_adapter: None,
            split_routes: Vec::new(),
        });
    };

    if let Some(reason) = &probe.conflicting_tunnel {
        let trimmed = reason.trim();
        let detail = if trimmed.is_empty() {
            "conflicting existing tunnel detected".to_string()
        } else {
            trimmed.to_string()
        };
        return Ok(DecisionOutcome {
            decision: NetworkDecision::Conflict { detail },
            primary_adapter: Some(primary.clone()),
            split_routes: Vec::new(),
        });
    }

    if let Some(conflicting) = find_tunnel_pool_conflict(policy, adapters) {
        let idx = conflicting.index;
        let ip = conflicting.ip;
        let pool = policy.tunnel_pool;
        let detail = format!("active adapter {idx} ({ip}) overlaps tunnel pool {pool}");
        return Ok(DecisionOutcome {
            decision: NetworkDecision::Conflict { detail },
            primary_adapter: Some(primary.clone()),
            split_routes: Vec::new(),
        });
    }

    if probe.office_tls_verified {
        let mut failed_prefixes = Vec::new();
        for prefix in &policy.allowed_prefixes {
            if !probe.is_prefix_reachable(*prefix) {
                failed_prefixes.push(*prefix);
            }
        }
        if failed_prefixes.is_empty() {
            return Ok(DecisionOutcome {
                decision: NetworkDecision::DirectOffice,
                primary_adapter: Some(primary.clone()),
                split_routes: Vec::new(),
            });
        }
        return Ok(DecisionOutcome {
            decision: NetworkDecision::DirectError { failed_prefixes },
            primary_adapter: Some(primary.clone()),
            split_routes: Vec::new(),
        });
    }

    let mut split_routes = policy.allowed_prefixes.clone();
    split_routes.sort();

    Ok(DecisionOutcome {
        decision: NetworkDecision::SplitTunnelVpn,
        primary_adapter: Some(primary.clone()),
        split_routes,
    })
}

/// Convenience wrapper returning only the [`NetworkDecision`] state.
pub fn decide(
    policy: &SplitPolicy,
    adapters: &[AdapterInfo],
    probe: &ProbeReport,
) -> Result<NetworkDecision, PolicyError> {
    Ok(evaluate(policy, adapters, probe)?.decision)
}

fn find_tunnel_pool_conflict<'a>(
    policy: &SplitPolicy,
    adapters: &'a [AdapterInfo],
) -> Option<&'a AdapterInfo> {
    let mut conflicts: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|adapter| adapter.is_up && policy.tunnel_pool.contains(&adapter.ip))
        .collect();
    conflicts.sort_by_key(|adapter| (adapter.index, adapter.ip));
    conflicts.into_iter().next()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn net(cidr: &str) -> Ipv4Net {
        cidr.parse().unwrap()
    }

    fn ip(addr: &str) -> Ipv4Addr {
        addr.parse().unwrap()
    }

    fn sample_policy() -> SplitPolicy {
        SplitPolicy::new(
            vec![net("198.51.100.0/24"), net("203.0.113.0/24")],
            net("192.0.2.0/24"),
            "probe.example.com",
            443,
        )
        .unwrap()
    }

    fn physical_adapter(index: u32, addr: &str, gw: &str, metric: u32) -> AdapterInfo {
        AdapterInfo {
            index,
            ip: ip(addr),
            gateway: Some(ip(gw)),
            metric,
            is_physical: true,
            is_up: true,
        }
    }

    #[test]
    fn rejects_default_route_and_invalid_policies() {
        let pool = net("192.0.2.0/24");
        let host = "probe.example.com";
        let valid = net("198.51.100.0/24");

        let res = SplitPolicy::new(vec![net("0.0.0.0/0")], pool, host, 443);
        assert_eq!(res, Err(PolicyError::DefaultRouteForbidden));

        let res = SplitPolicy::new(vec![valid], net("0.0.0.0/0"), host, 443);
        assert_eq!(res, Err(PolicyError::DefaultRouteForbidden));

        let res = SplitPolicy::new(Vec::new(), pool, host, 443);
        assert_eq!(res, Err(PolicyError::EmptyAllowedPrefixes));

        let non_canonical = net("198.51.100.5/24");
        let res = SplitPolicy::new(vec![non_canonical], pool, host, 443);
        assert_eq!(res, Err(PolicyError::NonCanonicalPrefix(non_canonical)));

        let res = SplitPolicy::new(vec![valid, valid], pool, host, 443);
        assert_eq!(res, Err(PolicyError::DuplicateAllowedPrefix(valid)));

        let overlap = net("192.0.2.0/25");
        let res = SplitPolicy::new(vec![overlap], pool, host, 443);
        let expected = PolicyError::TunnelPoolOverlap {
            prefix: overlap,
            tunnel_pool: pool,
        };
        assert_eq!(res, Err(expected));

        let res = SplitPolicy::new(vec![valid], pool, "   ", 443);
        assert_eq!(res, Err(PolicyError::EmptyProbeHost));

        let res = SplitPolicy::new(vec![valid], pool, host, 0);
        assert_eq!(res, Err(PolicyError::InvalidProbePort));
    }

    #[test]
    fn direct_office_when_tls_verified_and_all_prefixes_reachable() {
        let policy = sample_policy();
        let adapters = [physical_adapter(2, "198.51.100.25", "198.51.100.1", 10)];
        let probe = ProbeReport {
            prefix_probes: vec![
                PrefixProbe {
                    prefix: net("198.51.100.0/24"),
                    reachable: true,
                },
                PrefixProbe {
                    prefix: net("203.0.113.0/24"),
                    reachable: true,
                },
            ],
            office_tls_verified: true,
            conflicting_tunnel: None,
        };

        let outcome = evaluate(&policy, &adapters, &probe).unwrap();
        assert_eq!(outcome.decision, NetworkDecision::DirectOffice);
        assert_eq!(outcome.primary_adapter.unwrap().index, 2);
        assert!(outcome.split_routes.is_empty());
    }

    #[test]
    fn direct_error_when_office_tls_verified_but_prefix_unreachable() {
        let policy = sample_policy();
        let adapters = [physical_adapter(1, "198.51.100.25", "198.51.100.1", 10)];
        let probe = ProbeReport {
            prefix_probes: vec![
                PrefixProbe {
                    prefix: net("198.51.100.0/24"),
                    reachable: true,
                },
                PrefixProbe {
                    prefix: net("203.0.113.0/24"),
                    reachable: false,
                },
            ],
            office_tls_verified: true,
            conflicting_tunnel: None,
        };

        let decision = decide(&policy, &adapters, &probe).unwrap();
        let expected = NetworkDecision::DirectError {
            failed_prefixes: vec![net("203.0.113.0/24")],
        };
        assert_eq!(decision, expected);
    }

    #[test]
    fn split_tunnel_vpn_off_premises_excludes_default_route() {
        let policy = sample_policy();
        let adapters = [physical_adapter(4, "203.0.113.44", "203.0.113.1", 20)];
        let probe = ProbeReport {
            prefix_probes: Vec::new(),
            office_tls_verified: false,
            conflicting_tunnel: None,
        };

        let outcome = evaluate(&policy, &adapters, &probe).unwrap();
        let expected_routes = [net("198.51.100.0/24"), net("203.0.113.0/24")];
        assert_eq!(outcome.decision, NetworkDecision::SplitTunnelVpn);
        assert_eq!(outcome.split_routes, expected_routes);
        assert!(policy.is_route_allowed(net("198.51.100.128/25")));
        assert!(!policy.is_route_allowed(net("0.0.0.0/0")));
        assert!(policy.contains_ip(ip("203.0.113.99")));
        assert!(!policy.contains_ip(ip("192.0.2.10")));
    }

    #[test]
    fn conflict_on_existing_tunnel_or_tunnel_pool_overlap() {
        let policy = sample_policy();
        let adapters = [physical_adapter(3, "203.0.113.50", "203.0.113.1", 15)];
        let probe_with_vpn = ProbeReport {
            prefix_probes: Vec::new(),
            office_tls_verified: false,
            conflicting_tunnel: Some("utun9 already active".to_string()),
        };

        let decision = decide(&policy, &adapters, &probe_with_vpn).unwrap();
        let expected = NetworkDecision::Conflict {
            detail: "utun9 already active".to_string(),
        };
        assert_eq!(decision, expected);

        let overlapping_virtual = AdapterInfo {
            index: 9,
            ip: ip("192.0.2.42"),
            gateway: None,
            metric: 5,
            is_physical: false,
            is_up: true,
        };
        let clean_probe = ProbeReport {
            prefix_probes: Vec::new(),
            office_tls_verified: false,
            conflicting_tunnel: None,
        };
        let mixed_adapters = [adapters[0].clone(), overlapping_virtual];
        let decision = decide(&policy, &mixed_adapters, &clean_probe).unwrap();
        assert!(matches!(decision, NetworkDecision::Conflict { .. }));
    }

    #[test]
    fn offline_when_no_usable_physical_adapter_exists() {
        let policy = sample_policy();
        let adapters = [
            AdapterInfo {
                index: 1,
                ip: ip("198.51.100.2"),
                gateway: Some(ip("198.51.100.1")),
                metric: 5,
                is_physical: false,
                is_up: true,
            },
            AdapterInfo {
                index: 2,
                ip: ip("198.51.100.3"),
                gateway: Some(ip("198.51.100.1")),
                metric: 10,
                is_physical: true,
                is_up: false,
            },
            AdapterInfo {
                index: 3,
                ip: ip("198.51.100.4"),
                gateway: None,
                metric: 10,
                is_physical: true,
                is_up: true,
            },
        ];
        let probe = ProbeReport {
            prefix_probes: Vec::new(),
            office_tls_verified: false,
            conflicting_tunnel: None,
        };

        let decision = decide(&policy, &adapters, &probe).unwrap();
        assert_eq!(decision, NetworkDecision::Offline);
    }

    #[test]
    fn physical_adapters_order_deterministically() {
        let wifi = physical_adapter(7, "203.0.113.70", "203.0.113.1", 25);
        let eth_b = physical_adapter(5, "203.0.113.50", "203.0.113.1", 10);
        let eth_a = physical_adapter(2, "203.0.113.20", "203.0.113.1", 10);
        let adapters = [wifi, eth_b, eth_a];

        let ordered = ordered_physical_adapters(&adapters);
        let indices: Vec<u32> = ordered.iter().map(|a| a.index).collect();
        assert_eq!(indices, [2, 5, 7]);
        let primary = select_primary_physical_adapter(&adapters).unwrap();
        assert_eq!(primary.index, 2);
    }

    #[test]
    fn serde_round_trip_policy_and_outcome() {
        let policy = sample_policy();
        let json = serde_json::to_string(&policy).unwrap();
        let parsed: SplitPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, policy);
        assert!(parsed.validate().is_ok());
    }
}
