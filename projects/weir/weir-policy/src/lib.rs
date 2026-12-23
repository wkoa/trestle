//! Weir Policy: pure, IO-free zero-trust split-tunnel routing decision engine.
//!
//! Validates split-tunnel prefix policies (strictly forbidding `0.0.0.0/0`,
//! non-canonical prefixes, special-use/reserved IPv4 ranges, overlapping allowed
//! prefixes, and tunnel-pool overlaps), orders physical uplink adapters
//! deterministically, and maps probe observations into an explicit
//! [`NetworkDecision`] state machine.
//!
//! # Example
//!
//! ```
//! use std::net::Ipv4Addr;
//! use ipnet::Ipv4Net;
//! use weir_policy::{decide, AdapterInfo, NetworkDecision, ProbeReport, SplitPolicy};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let policy = SplitPolicy::new(
//!     vec!["198.51.100.0/24".parse::<Ipv4Net>()?],
//!     "192.0.2.0/24".parse::<Ipv4Net>()?,
//!     "probe.example.com",
//!     443,
//! )?;
//! let adapters = [AdapterInfo {
//!     index: 1,
//!     ip: Ipv4Addr::new(203, 0, 113, 10),
//!     gateway: Some(Ipv4Addr::new(203, 0, 113, 1)),
//!     metric: 10,
//!     is_physical: true,
//!     is_up: true,
//! }];
//! let probe = ProbeReport {
//!     prefix_probes: Vec::new(),
//!     office_tls_verified: false,
//!     conflicting_tunnel: None,
//! };
//! assert_eq!(decide(&policy, &adapters, &probe)?, NetworkDecision::SplitTunnelVpn);
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permitted length (in bytes) of a DNS hostname in [`SplitPolicy::probe_host`].
pub const MAX_PROBE_HOST_LEN: usize = 253;

/// Inclusive IPv4 address ranges for special-use/reserved CIDRs forbidden in split policies:
/// - `0.0.0.0/8` (unspecified / "this host on this network")
/// - `127.0.0.0/8` (loopback)
/// - `169.254.0.0/16` (link-local / cloud metadata)
/// - `224.0.0.0/4` (multicast)
/// - `240.0.0.0/4` (reserved for future use, including limited broadcast `255.255.255.255/32`)
const RESERVED_IPV4_RANGES: [(u32, u32); 5] = [
    (0x0000_0000, 0x00FF_FFFF),
    (0x7F00_0000, 0x7FFF_FFFF),
    (0xA9FE_0000, 0xA9FE_FFFF),
    (0xE000_0000, 0xEFFF_FFFF),
    (0xF000_0000, 0xFFFF_FFFF),
];

/// Validation errors raised by [`SplitPolicy`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Policy declared an empty `allowed_prefixes` list.
    #[error("split policy must declare at least one allowed prefix")]
    EmptyAllowedPrefixes,
    /// Policy attempted to route or allocate the default route `0.0.0.0/0`.
    #[error("default route 0.0.0.0/0 is forbidden in split-tunnel policy")]
    DefaultRouteForbidden,
    /// Prefix has non-zero host bits (e.g., `198.51.100.5/24` instead of `198.51.100.0/24`).
    #[error("prefix {0} must be in canonical network form (host bits zeroed)")]
    NonCanonicalPrefix(Ipv4Net),
    /// Prefix overlaps a forbidden special-use IPv4 range (unspecified, loopback, link-local,
    /// multicast, or reserved/broadcast).
    #[error("special-use or reserved prefix {0} is forbidden in split-tunnel policy")]
    ReservedPrefixForbidden(Ipv4Net),
    /// Identical prefix appeared more than once in `allowed_prefixes`.
    #[error("duplicate allowed prefix: {0}")]
    DuplicateAllowedPrefix(Ipv4Net),
    /// Two distinct `allowed_prefixes` entries overlap, creating an ambiguous route table.
    #[error("allowed prefixes {first} and {second} overlap")]
    OverlappingAllowedPrefixes {
        /// Earlier allowed prefix in the policy list.
        first: Ipv4Net,
        /// Later conflicting allowed prefix in the policy list.
        second: Ipv4Net,
    },
    /// Tunnel pool prefix length exceeds `/30` and cannot host usable peer addresses.
    #[error("tunnel pool {0} is too small (prefix length must be <= 30)")]
    TunnelPoolTooSmall(Ipv4Net),
    /// An allowed split prefix overlaps the virtual tunnel address pool.
    #[error("allowed prefix {prefix} overlaps tunnel pool {tunnel_pool}")]
    TunnelPoolOverlap {
        /// Conflicting allowed prefix.
        prefix: Ipv4Net,
        /// Tunnel pool prefix.
        tunnel_pool: Ipv4Net,
    },
    /// Probe endpoint host is empty or whitespace-only.
    #[error("probe endpoint host must not be empty")]
    EmptyProbeHost,
    /// Probe endpoint host contains invalid characters or exceeds [`MAX_PROBE_HOST_LEN`].
    #[error("invalid probe endpoint host: {0}")]
    InvalidProbeHost(&'static str),
    /// Probe endpoint port is zero.
    #[error("probe endpoint port must be non-zero")]
    InvalidProbePort,
}

/// Declarative split-tunnel policy restricting routed prefixes and tunnel pool bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitPolicy {
    /// Non-overlapping canonical IPv4 prefixes permitted through the split tunnel.
    pub allowed_prefixes: Vec<Ipv4Net>,
    /// Dedicated canonical IPv4 CIDR pool for virtual tunnel interface addressing (`<= /30`).
    pub tunnel_pool: Ipv4Net,
    /// Hostname of the direct office TLS reachability probe endpoint.
    pub probe_host: String,
    /// Non-zero TCP port of the direct office TLS reachability probe endpoint.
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
        if is_reserved_prefix(self.tunnel_pool) {
            return Err(PolicyError::ReservedPrefixForbidden(self.tunnel_pool));
        }
        if self.tunnel_pool.prefix_len() > 30 {
            return Err(PolicyError::TunnelPoolTooSmall(self.tunnel_pool));
        }

        let mut seen = BTreeSet::new();
        let mut validated: Vec<Ipv4Net> = Vec::with_capacity(self.allowed_prefixes.len());
        for prefix in &self.allowed_prefixes {
            if prefix.prefix_len() == 0 {
                return Err(PolicyError::DefaultRouteForbidden);
            }
            if *prefix != prefix.trunc() {
                return Err(PolicyError::NonCanonicalPrefix(*prefix));
            }
            if is_reserved_prefix(*prefix) {
                return Err(PolicyError::ReservedPrefixForbidden(*prefix));
            }
            if !seen.insert(*prefix) {
                return Err(PolicyError::DuplicateAllowedPrefix(*prefix));
            }
            for existing in &validated {
                if prefixes_overlap(*existing, *prefix) {
                    return Err(PolicyError::OverlappingAllowedPrefixes {
                        first: *existing,
                        second: *prefix,
                    });
                }
            }
            if prefixes_overlap(*prefix, self.tunnel_pool) {
                return Err(PolicyError::TunnelPoolOverlap {
                    prefix: *prefix,
                    tunnel_pool: self.tunnel_pool,
                });
            }
            validated.push(*prefix);
        }

        validate_probe_host(&self.probe_host)?;
        if self.probe_port == 0 {
            return Err(PolicyError::InvalidProbePort);
        }

        Ok(())
    }

    /// Returns `true` only if `candidate` is non-default, canonical (zeroed host bits),
    /// non-reserved, and covered by an allowed split prefix.
    ///
    /// # Example
    ///
    /// ```
    /// use ipnet::Ipv4Net;
    /// use weir_policy::SplitPolicy;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let policy = SplitPolicy::new(
    ///     vec!["198.51.100.0/24".parse::<Ipv4Net>()?],
    ///     "192.0.2.0/24".parse::<Ipv4Net>()?,
    ///     "probe.example.com",
    ///     443,
    /// )?;
    /// assert!(policy.is_route_allowed("198.51.100.128/25".parse()?));
    /// // Non-canonical host-bit prefixes are rejected.
    /// assert!(!policy.is_route_allowed("198.51.100.5/24".parse()?));
    /// assert!(!policy.is_route_allowed("0.0.0.0/0".parse()?));
    /// # Ok(())
    /// # }
    /// ```
    pub fn is_route_allowed(&self, candidate: Ipv4Net) -> bool {
        if candidate.prefix_len() == 0 {
            return false;
        }
        if candidate != candidate.trunc() {
            return false;
        }
        if is_reserved_prefix(candidate) {
            return false;
        }
        for allowed in &self.allowed_prefixes {
            if allowed.contains(&candidate) {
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

fn validate_probe_host(probe_host: &str) -> Result<(), PolicyError> {
    if probe_host.trim().is_empty() {
        return Err(PolicyError::EmptyProbeHost);
    }
    if probe_host.len() > MAX_PROBE_HOST_LEN {
        return Err(PolicyError::InvalidProbeHost(
            "probe_host exceeds maximum DNS length of 253 bytes",
        ));
    }
    if probe_host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PolicyError::InvalidProbeHost(
            "probe_host must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Returns `true` if `prefix` overlaps any forbidden special-use IPv4 range:
/// `0.0.0.0/8` (unspecified), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local),
/// `224.0.0.0/4` (multicast), or `240.0.0.0/4` (reserved / broadcast `255.255.255.255/32`).
pub fn is_reserved_prefix(prefix: Ipv4Net) -> bool {
    let lo = u32::from(prefix.network());
    let hi = u32::from(prefix.broadcast());
    RESERVED_IPV4_RANGES
        .iter()
        .any(|&(r_lo, r_hi)| lo <= r_hi && r_lo <= hi)
}

/// Returns `true` if `ip` is a routable unicast IPv4 address outside special-use ranges.
fn is_usable_unicast_ipv4(ip: Ipv4Addr) -> bool {
    let addr = u32::from(ip);
    !RESERVED_IPV4_RANGES
        .iter()
        .any(|&(r_lo, r_hi)| addr >= r_lo && addr <= r_hi)
}

/// Returns `true` if two IPv4 CIDR prefixes share any address.
pub fn prefixes_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b) || b.contains(&a)
}

/// Snapshot of a host network interface inspected by the policy engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInfo {
    /// OS interface index used as a deterministic tie-breaker.
    pub index: u32,
    /// Assigned IPv4 address of the interface.
    pub ip: Ipv4Addr,
    /// Optional default IPv4 gateway configured on the interface.
    pub gateway: Option<Ipv4Addr>,
    /// Route metric (lower values are preferred).
    pub metric: u32,
    /// Whether this adapter is a physical uplink (as opposed to virtual/tunnel).
    pub is_physical: bool,
    /// Whether the adapter is administratively and operationally up.
    pub is_up: bool,
}

impl AdapterInfo {
    /// Returns `true` if this adapter is an active physical uplink with a usable unicast IP
    /// and gateway (rejecting unspecified, loopback, link-local, multicast, broadcast, and
    /// reserved addresses).
    pub fn is_usable_physical(&self) -> bool {
        if !self.is_physical || !self.is_up {
            return false;
        }
        if !is_usable_unicast_ipv4(self.ip) {
            return false;
        }
        let Some(gateway) = self.gateway else {
            return false;
        };
        is_usable_unicast_ipv4(gateway)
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
    /// Policy prefix probed directly over the physical uplink.
    pub prefix: Ipv4Net,
    /// Whether the prefix was directly reachable without a tunnel.
    pub reachable: bool,
}

/// Probe report consumed by Weir's pure split-tunnel decision engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    /// Per-prefix direct reachability observations.
    pub prefix_probes: Vec<PrefixProbe>,
    /// Whether the office TLS verification endpoint authenticated successfully directly.
    pub office_tls_verified: bool,
    /// Description of an existing conflicting tunnel detected on the host, if any.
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
    Conflict {
        /// Human-readable description of the detected routing conflict.
        detail: String,
    },
    /// Office TLS endpoint verified, but one or more allowed prefixes are unreachable directly.
    DirectError {
        /// Allowed prefixes that failed direct reachability checks.
        failed_prefixes: Vec<Ipv4Net>,
    },
    /// No usable physical network adapter with a valid IP and gateway is available.
    Offline,
}

/// Complete evaluation result pairing [`NetworkDecision`] with selected uplink and routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionOutcome {
    /// Computed routing decision.
    pub decision: NetworkDecision,
    /// Selected highest-priority physical uplink, if available.
    pub primary_adapter: Option<AdapterInfo>,
    /// Sorted split-tunnel routes to program (non-empty only for [`NetworkDecision::SplitTunnelVpn`]).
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

        let non_canonical_pool = net("192.0.2.1/24");
        let res = SplitPolicy::new(vec![valid], non_canonical_pool, host, 443);
        assert_eq!(
            res,
            Err(PolicyError::NonCanonicalPrefix(non_canonical_pool))
        );

        let tiny_pool = net("192.0.2.0/31");
        let res = SplitPolicy::new(vec![valid], tiny_pool, host, 443);
        assert_eq!(res, Err(PolicyError::TunnelPoolTooSmall(tiny_pool)));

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
    fn rejects_special_use_and_reserved_cidrs_in_allowed_prefixes_and_tunnel_pool() {
        let valid_allowed = vec![net("198.51.100.0/24")];
        let valid_pool = net("192.0.2.0/24");
        let host = "probe.example.com";

        let forbidden_cidrs = [
            "0.0.0.0/8",
            "0.10.0.0/16",
            "127.0.0.0/8",
            "127.0.0.1/32",
            "169.254.0.0/16",
            "169.254.169.254/32",
            "224.0.0.0/4",
            "239.255.0.0/16",
            "240.0.0.0/4",
            "255.255.255.255/32",
            // Supernets swallowing reserved ranges must also be rejected.
            "0.0.0.0/1",
            "128.0.0.0/1",
            "126.0.0.0/7",
        ];

        for cidr in forbidden_cidrs {
            let prefix = net(cidr);
            assert!(
                is_reserved_prefix(prefix),
                "expected {cidr} to be classified as reserved"
            );

            let allowed_res = SplitPolicy::new(vec![prefix], valid_pool, host, 443);
            assert_eq!(
                allowed_res,
                Err(PolicyError::ReservedPrefixForbidden(prefix)),
                "allowed_prefixes should reject {cidr}"
            );

            let pool_res = SplitPolicy::new(valid_allowed.clone(), prefix, host, 443);
            assert_eq!(
                pool_res,
                Err(PolicyError::ReservedPrefixForbidden(prefix)),
                "tunnel_pool should reject {cidr}"
            );
        }
    }

    #[test]
    fn rejects_overlapping_allowed_prefixes() {
        let pool = net("192.0.2.0/24");
        let host = "probe.example.com";
        let supernet = net("198.51.100.0/24");
        let subnet = net("198.51.100.0/25");

        let res = SplitPolicy::new(vec![supernet, subnet], pool, host, 443);
        assert_eq!(
            res,
            Err(PolicyError::OverlappingAllowedPrefixes {
                first: supernet,
                second: subnet,
            })
        );

        let rev = SplitPolicy::new(vec![subnet, supernet], pool, host, 443);
        assert_eq!(
            rev,
            Err(PolicyError::OverlappingAllowedPrefixes {
                first: subnet,
                second: supernet,
            })
        );

        // Adjacent non-overlapping sibling /25 prefixes are valid.
        let lower = net("198.51.100.0/25");
        let upper = net("198.51.100.128/25");
        assert!(SplitPolicy::new(vec![lower, upper], pool, host, 443).is_ok());
    }

    #[test]
    fn validates_probe_host_characters_and_length() {
        let allowed = vec![net("198.51.100.0/24")];
        let pool = net("192.0.2.0/24");

        for bad_host in [
            "probe example.com",
            " probe.example.com",
            "probe.example.com ",
            "probe.example.com\n",
            "probe.example.com\r",
            "probe.example.com\t",
            "probe.example.com\0",
        ] {
            assert!(
                matches!(
                    SplitPolicy::new(allowed.clone(), pool, bad_host, 443),
                    Err(PolicyError::InvalidProbeHost(_))
                ),
                "expected InvalidProbeHost for {bad_host:?}"
            );
        }

        let max_valid_host = "a".repeat(MAX_PROBE_HOST_LEN);
        assert!(SplitPolicy::new(allowed.clone(), pool, max_valid_host, 443).is_ok());

        let too_long_host = "a".repeat(MAX_PROBE_HOST_LEN + 1);
        assert!(matches!(
            SplitPolicy::new(allowed, pool, too_long_host, 443),
            Err(PolicyError::InvalidProbeHost(_))
        ));
    }

    #[test]
    fn is_route_allowed_rejects_non_canonical_and_default_candidates() {
        let policy = sample_policy();

        // Canonical exact and subnet routes inside allowed_prefixes pass.
        assert!(policy.is_route_allowed(net("198.51.100.0/24")));
        assert!(policy.is_route_allowed(net("198.51.100.128/25")));
        assert!(policy.is_route_allowed(net("203.0.113.42/32")));

        // Non-canonical candidates with host bits set MUST be rejected.
        assert!(!policy.is_route_allowed(net("198.51.100.5/24")));
        assert!(!policy.is_route_allowed(net("198.51.100.129/25")));
        assert!(!policy.is_route_allowed(net("203.0.113.1/24")));

        // Default route, supernets, tunnel pool, and reserved ranges are rejected.
        assert!(!policy.is_route_allowed(net("0.0.0.0/0")));
        assert!(!policy.is_route_allowed(net("198.51.100.0/23")));
        assert!(!policy.is_route_allowed(net("192.0.2.0/24")));
        assert!(!policy.is_route_allowed(net("169.254.0.0/16")));
    }

    #[test]
    fn adapter_is_usable_physical_rejects_special_use_ips_and_gateways() {
        let valid_ip = "203.0.113.10";
        let valid_gw = "203.0.113.1";
        assert!(physical_adapter(1, valid_ip, valid_gw, 10).is_usable_physical());

        let bad_addrs = [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "169.254.1.10",
            "169.254.169.254",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
        ];

        for bad in bad_addrs {
            assert!(
                !physical_adapter(1, bad, valid_gw, 10).is_usable_physical(),
                "adapter IP {bad} should be rejected"
            );
            assert!(
                !physical_adapter(1, valid_ip, bad, 10).is_usable_physical(),
                "gateway IP {bad} should be rejected"
            );
        }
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
    fn direct_error_when_office_tls_verified_but_prefix_unreachable_or_missing() {
        let policy = sample_policy();
        let adapters = [physical_adapter(1, "198.51.100.25", "198.51.100.1", 10)];

        // Explicit failure or conflicting probe entry triggers DirectError.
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

        // Missing probe observation is also treated as unreachable.
        let partial_probe = ProbeReport {
            prefix_probes: vec![PrefixProbe {
                prefix: net("198.51.100.0/24"),
                reachable: true,
            }],
            office_tls_verified: true,
            conflicting_tunnel: None,
        };
        assert_eq!(
            decide(&policy, &adapters, &partial_probe).unwrap(),
            NetworkDecision::DirectError {
                failed_prefixes: vec![net("203.0.113.0/24")],
            }
        );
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

        // Blank conflicting_tunnel string falls back to a descriptive default detail.
        let blank_conflict_probe = ProbeReport {
            prefix_probes: Vec::new(),
            office_tls_verified: false,
            conflicting_tunnel: Some("   ".to_string()),
        };
        assert_eq!(
            decide(&policy, &adapters, &blank_conflict_probe).unwrap(),
            NetworkDecision::Conflict {
                detail: "conflicting existing tunnel detected".to_string(),
            }
        );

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
            // Link-local APIPA adapter is not usable.
            physical_adapter(4, "169.254.10.20", "169.254.10.1", 5),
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
