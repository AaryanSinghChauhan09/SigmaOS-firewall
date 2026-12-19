// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn cli_emits_default_deny_policy_and_validates_ports() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_sigmaos-firewall");

    // Act
    let pol = Command::new(bin)
        .arg("default-policy")
        .output()
        .expect("default-policy");
    let ok = Command::new(bin)
        .args(["ufw-cmd", "allow", "443/tcp"])
        .output()
        .expect("allow 443");
    let bad_port = Command::new(bin)
        .args(["validate-port", "99999"])
        .output()
        .expect("bad port");
    let bad_proto = Command::new(bin)
        .args(["validate-port", "80/icmp"])
        .output()
        .expect("bad proto");
    let zero_port = Command::new(bin)
        .args(["validate-port", "0/tcp"])
        .output()
        .expect("port 0");

    // Assert
    let ptxt = String::from_utf8_lossy(&pol.stdout);
    assert!(ptxt.contains("policy drop;"), "policy={ptxt}");
    assert_eq!(
        String::from_utf8_lossy(&ok.stdout).trim(),
        "ufw allow 443/tcp"
    );
    assert!(!bad_port.status.success());
    assert!(!bad_proto.status.success());
    assert!(!zero_port.status.success());
}
