//! SigmaOS-firewall — reusable firewall policy model compiling to nftables.
//!
//! Models tables, base/regular chains, packet matches (protocol, port,
//! CIDR, conntrack state, interfaces), verdicts, and NAT rules, then
//! renders a deterministic `nft -f` script. This is the engine layer;
//! user-facing frontends (e.g. `SigmaOS-ufw`) build policies on top.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Errors raised while building or compiling a firewall policy.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FirewallError {
    /// Port outside `1..=65535`.
    #[error("invalid port '{0}'")]
    InvalidPort(String),
    /// Malformed IP address or CIDR.
    #[error("invalid CIDR '{0}'")]
    InvalidCidr(String),
    /// Unknown nftables hook name.
    #[error("unknown hook '{0}'")]
    InvalidHook(String),
}

/// Packet verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Accept the packet.
    Accept,
    /// Silently drop the packet.
    Drop,
    /// Reject the packet.
    Reject,
}

impl Verdict {
    fn nft(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
            Self::Reject => "reject",
        }
    }
}

/// Netfilter hook a base chain attaches to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Hook {
    /// Input chain.
    Input,
    /// Forward chain.
    Forward,
    /// Output chain.
    Output,
}

impl Hook {
    fn nft(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Forward => "forward",
            Self::Output => "output",
        }
    }
}

/// Transport protocol match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP.
    Icmp,
    /// Any transport.
    Any,
}

/// Conntrack states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CtState {
    /// New connection.
    New,
    /// Established connection.
    Established,
    /// Related connection.
    Related,
    /// Invalid conntrack entry.
    Invalid,
}

/// A single packet match predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "match", rename_all = "snake_case")]
pub enum PacketMatch {
    /// Transport protocol.
    Proto(Proto),
    /// Destination port.
    Dport(u16),
    /// Source IP or CIDR.
    Saddr(String),
    /// Destination IP or CIDR.
    Daddr(String),
    /// Conntrack states.
    CtState(Vec<CtState>),
    /// Inbound interface name.
    Iif(String),
    /// Outbound interface name.
    Oif(String),
}

/// A rule: all matches must hold, then the verdict applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Match predicates (ANDed).
    pub matches: Vec<PacketMatch>,
    /// Verdict when all matches hold.
    pub verdict: Verdict,
}

/// A chain. `hook`/`priority`/`policy` make it a base chain; `None` hook
/// makes it a regular chain jumped to from other rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chain {
    /// Chain name.
    pub name: String,
    /// Base-chain hook, if any.
    pub hook: Option<Hook>,
    /// Base-chain priority (filter = 0).
    pub priority: i32,
    /// Base-chain policy for unmatched packets.
    pub policy: Verdict,
    /// Ordered rules.
    pub rules: Vec<Rule>,
}

impl Chain {
    /// Create a regular (non-base) chain.
    pub fn regular(name: &str) -> Self {
        Self {
            name: name.to_string(),
            hook: None,
            priority: 0,
            policy: Verdict::Accept,
            rules: Vec::new(),
        }
    }

    /// Create a base chain on `hook` with `policy`.
    pub fn base(name: &str, hook: Hook, policy: Verdict) -> Self {
        Self {
            name: name.to_string(),
            hook: Some(hook),
            priority: 0,
            policy,
            rules: Vec::new(),
        }
    }
}

/// NAT rule kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NatKind {
    /// Masquerade outbound traffic.
    Masquerade,
    /// Destination NAT to `addr` (optionally `port`).
    Dnat {
        /// Target address.
        addr: String,
        /// Optional target port.
        port: Option<u16>,
    },
}

/// NAT rule bound to `prerouting` or `postrouting`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatRule {
    /// Which NAT chain.
    pub chain: NatChain,
    /// Match predicates selecting traffic.
    pub matches: Vec<PacketMatch>,
    /// NAT action.
    pub kind: NatKind,
}

/// NAT chain selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatChain {
    /// Before routing decision.
    Prerouting,
    /// After routing decision.
    Postrouting,
}

/// Complete firewall policy for one `inet` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// nftables table name (default `sigmaos_filter`).
    pub table: String,
    /// Chains in declaration order.
    pub chains: Vec<Chain>,
    /// NAT rules.
    pub nat: Vec<NatRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            table: "sigmaos_filter".to_string(),
            chains: vec![
                Chain::base("input", Hook::Input, Verdict::Drop),
                Chain::base("forward", Hook::Forward, Verdict::Drop),
                Chain::base("output", Hook::Output, Verdict::Accept),
            ],
            nat: Vec::new(),
        }
    }
}

fn validate_port(p: u16) -> Result<(), FirewallError> {
    if p == 0 {
        return Err(FirewallError::InvalidPort("0".to_string()));
    }
    Ok(())
}

fn validate_cidr(raw: &str) -> Result<String, FirewallError> {
    let s = raw.trim();
    let ip_str = s.split('/').next().unwrap_or(s);
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| FirewallError::InvalidCidr(s.to_string()))?;
    if let Some((_, prefix)) = s.split_once('/') {
        let p: u8 = prefix
            .parse()
            .map_err(|_| FirewallError::InvalidCidr(s.to_string()))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if p > max {
            return Err(FirewallError::InvalidCidr(s.to_string()));
        }
    }
    Ok(s.to_string())
}

fn match_clause(m: &PacketMatch) -> Result<String, FirewallError> {
    Ok(match m {
        PacketMatch::Proto(Proto::Any) => String::new(),
        PacketMatch::Proto(p) => format!(
            "{} ",
            match p {
                Proto::Tcp => "tcp",
                Proto::Udp => "udp",
                Proto::Icmp => "ip protocol icmp",
                Proto::Any => unreachable!(),
            }
        ),
        PacketMatch::Dport(p) => {
            validate_port(*p)?;
            format!("dport {p} ")
        }
        PacketMatch::Saddr(c) => {
            let v = validate_cidr(c)?;
            if v.contains(':') {
                format!("ip6 saddr {v} ")
            } else {
                format!("ip saddr {v} ")
            }
        }
        PacketMatch::Daddr(c) => {
            let v = validate_cidr(c)?;
            if v.contains(':') {
                format!("ip6 daddr {v} ")
            } else {
                format!("ip daddr {v} ")
            }
        }
        PacketMatch::CtState(states) => {
            let list = states
                .iter()
                .map(|s| match s {
                    CtState::New => "new",
                    CtState::Established => "established",
                    CtState::Related => "related",
                    CtState::Invalid => "invalid",
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("ct state {list} ")
        }
        PacketMatch::Iif(name) => format!("iif \"{name}\" "),
        PacketMatch::Oif(name) => format!("oif \"{name}\" "),
    })
}

/// Compile a [`Policy`] into a deterministic `nft -f` script.
pub fn compile_nftables(policy: &Policy) -> Result<String, FirewallError> {
    let mut out = String::new();
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str(&format!("table inet {} {{\n", policy.table));
    out.push_str(&format!("  delete table inet {}\n", policy.table));
    for chain in &policy.chains {
        match chain.hook {
            Some(hook) => out.push_str(&format!(
                "  chain {} {{\n    type filter hook {} priority {}; policy {};\n",
                chain.name,
                hook.nft(),
                chain.priority,
                chain.policy.nft()
            )),
            None => out.push_str(&format!("  chain {} {{\n", chain.name)),
        }
        for rule in &chain.rules {
            let mut clause = String::new();
            for m in &rule.matches {
                clause.push_str(&match_clause(m)?);
            }
            clause.push_str(rule.verdict.nft());
            out.push_str(&format!("    {}\n", clause.trim_end()));
        }
        out.push_str("  }\n");
    }
    if !policy.nat.is_empty() {
        for (chain_name, is_prerouting) in [("prerouting", true), ("postrouting", false)] {
            let relevant: Vec<&NatRule> = policy
                .nat
                .iter()
                .filter(|n| (n.chain == NatChain::Prerouting) == is_prerouting)
                .collect();
            if relevant.is_empty() {
                continue;
            }
            let hook = if is_prerouting {
                "prerouting"
            } else {
                "postrouting"
            };
            out.push_str(&format!(
                "  chain nat_{chain_name} {{\n    type nat hook {hook} priority -100; policy accept;\n"
            ));
            for n in relevant {
                let mut clause = String::new();
                for m in &n.matches {
                    clause.push_str(&match_clause(m)?);
                }
                match &n.kind {
                    NatKind::Masquerade => clause.push_str("masquerade"),
                    NatKind::Dnat { addr, port } => {
                        let ip: IpAddr = addr
                            .parse()
                            .map_err(|_| FirewallError::InvalidCidr(addr.clone()))?;
                        if let Some(p) = port {
                            validate_port(*p)?;
                            clause.push_str(&format!("dnat to {ip}:{p}"));
                        } else {
                            clause.push_str(&format!("dnat to {ip}"));
                        }
                    }
                }
                out.push_str(&format!("    {}\n", clause.trim_end()));
            }
            out.push_str("  }\n");
        }
    }
    out.push_str("}\n");
    Ok(out)
}
