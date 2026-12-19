// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! sigmaos-firewall — ufw/nftables rule validator and safe-default policy generator.

use std::env;
use std::process::ExitCode;

const USAGE: &str = "usage: sigmaos-firewall <command> [args]\n\
commands:\n\
  default-policy                  emit default-deny inbound nftables ruleset\n\
  validate-port <port[/proto]>    validate TCP/UDP port specification\n\
  ufw-cmd <allow|deny> <port>     print ufw rule command";

fn validate_port(spec: &str) -> Result<(u16, &'static str), String> {
    let (port_s, proto) = match spec.split_once('/') {
        Some((p, pr)) => (p, pr),
        None => (spec, "tcp"),
    };
    let proto_norm = match proto.to_ascii_lowercase().as_str() {
        "tcp" => "tcp",
        "udp" => "udp",
        other => return Err(format!("unsupported protocol '{other}' (expected tcp|udp)")),
    };
    let port: u16 = port_s
        .parse()
        .map_err(|_| format!("invalid port '{port_s}'"))?;
    if port == 0 {
        return Err("port 0 is reserved".to_string());
    }
    Ok((port, proto_norm))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match cmd {
        "-h" | "--help" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        "default-policy" => {
            println!("table inet sigmaos_filter {{");
            println!("  chain input {{");
            println!("    type filter hook input priority filter; policy drop;");
            println!("    ct state established,related accept");
            println!("    iif \"lo\" accept");
            println!("  }}");
            println!("  chain forward {{");
            println!("    type filter hook forward priority filter; policy drop;");
            println!("  }}");
            println!("  chain output {{");
            println!("    type filter hook output priority filter; policy accept;");
            println!("  }}");
            println!("}}");
            ExitCode::SUCCESS
        }
        "validate-port" => {
            let Some(spec) = args.get(1) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            match validate_port(spec) {
                Ok((p, pr)) => {
                    println!("{p}/{pr}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("sigmaos-firewall: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "ufw-cmd" => {
            if args.len() != 3 {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            let action = match args[1].as_str() {
                "allow" => "allow",
                "deny" => "deny",
                other => {
                    eprintln!("sigmaos-firewall: invalid action '{other}' (expected allow|deny)");
                    return ExitCode::FAILURE;
                }
            };
            match validate_port(&args[2]) {
                Ok((p, pr)) => {
                    println!("ufw {action} {p}/{pr}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("sigmaos-firewall: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("sigmaos-firewall: unknown command '{other}'");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
