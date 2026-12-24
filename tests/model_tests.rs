// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use pretty_assertions::assert_eq;
use sigmaos_firewall_lib::*;

#[test]
fn default_policy_compiles_safe_ruleset_aaa() {
    // Arrange
    let policy = Policy::default();

    // Act
    let nft = compile_nftables(&policy).expect("compile");

    // Assert
    assert!(nft.contains("table inet sigmaos_filter"));
    assert!(nft.contains("chain input"));
    assert!(nft.contains("policy drop;"));
    assert!(nft.contains("chain forward"));
    assert!(nft.contains("chain output"));
}

#[test]
fn rules_with_matches_compile_deterministically_aaa() {
    // Arrange
    let mut input = Chain::base("input", Hook::Input, Verdict::Drop);
    input.rules.push(Rule {
        matches: vec![
            PacketMatch::Proto(Proto::Tcp),
            PacketMatch::Dport(22),
            PacketMatch::Saddr("10.0.0.0/8".into()),
            PacketMatch::CtState(vec![CtState::New]),
        ],
        verdict: Verdict::Accept,
    });
    let policy = Policy {
        table: "t".into(),
        chains: vec![input],
        nat: vec![],
    };

    // Act
    let nft = compile_nftables(&policy).expect("compile");

    // Assert
    assert!(nft.contains("ip saddr 10.0.0.0/8 "));
    assert!(nft.contains("dport 22 "));
    assert!(nft.contains("ct state new accept"));
}

#[test]
fn nat_rules_compile_to_nat_chains_aaa() {
    // Arrange
    let policy = Policy {
        nat: vec![
            NatRule {
                chain: NatChain::Postrouting,
                matches: vec![PacketMatch::Saddr("192.168.0.0/16".into())],
                kind: NatKind::Masquerade,
            },
            NatRule {
                chain: NatChain::Prerouting,
                matches: vec![PacketMatch::Dport(443)],
                kind: NatKind::Dnat {
                    addr: "203.0.113.10".into(),
                    port: Some(8443),
                },
            },
        ],
        ..Policy::default()
    };

    // Act
    let nft = compile_nftables(&policy).expect("compile");

    // Assert
    assert!(nft.contains("chain nat_postrouting"));
    assert!(nft.contains("masquerade"));
    assert!(nft.contains("chain nat_prerouting"));
    assert!(nft.contains("dnat to 203.0.113.10:8443"));
}

#[test]
fn invalid_inputs_rejected_aaa() {
    // Arrange & Act & Assert
    let mut input = Chain::base("input", Hook::Input, Verdict::Drop);
    input.rules.push(Rule {
        matches: vec![PacketMatch::Dport(0)],
        verdict: Verdict::Accept,
    });
    let bad_port = Policy {
        chains: vec![input.clone()],
        ..Policy::default()
    };
    assert!(matches!(
        compile_nftables(&bad_port),
        Err(FirewallError::InvalidPort(_))
    ));

    input.rules[0].matches = vec![PacketMatch::Saddr("999.1.1.1/99".into())];
    let bad_cidr = Policy {
        chains: vec![input],
        ..Policy::default()
    };
    assert!(matches!(
        compile_nftables(&bad_cidr),
        Err(FirewallError::InvalidCidr(_))
    ));
}

#[test]
fn serde_round_trip_aaa() {
    // Arrange
    let policy = Policy::default();

    // Act
    let json = serde_json::to_string(&policy).expect("serialize");
    let back: Policy = serde_json::from_str(&json).expect("deserialize");

    // Assert
    assert_eq!(back, policy);
}
