use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use ipnet::IpNet;
use reqwest::Url;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Action {
    #[default]
    Deny,
    Allow,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Allow => "allow",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    #[serde(default)]
    default: Action,
    #[serde(default)]
    allow: Vec<Grant>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Grant {
    Host { host: String, ports: Vec<u16> },
    Cidr { cidr: IpNet, ports: Vec<u16> },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    #[serde(default)]
    default: Action,
    #[serde(default)]
    rules: Vec<RequestRule>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RequestRule {
    host: Option<String>,
    path: Option<String>,
    methods: Option<Vec<String>>,
    grpc: Option<bool>,
    action: Action,
}

#[derive(Deserialize, Serialize)]
#[serde(try_from = "Input")]
pub struct Rules {
    network: Network,
    proxy: Option<Proxy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    network: Network,
    proxy: Option<Proxy>,
}

impl TryFrom<Input> for Rules {
    type Error = io::Error;

    fn try_from(input: Input) -> io::Result<Self> {
        Self::resolve(Some(input.network), input.proxy)?
            .ok_or_else(|| invalid("offline policy cannot start a network broker"))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn valid_name(host: &str) -> bool {
    host == "localhost"
        || (host.len() <= 253
            && host.contains('.')
            && host
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()))
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}

fn normalize_pattern(host: &mut String, proxy: bool) -> io::Result<()> {
    host.make_ascii_lowercase();
    if proxy && let Ok(ip) = host.parse::<IpAddr>() {
        *host = ip.to_string();
        return Ok(());
    }
    let name = host.strip_prefix("*.").unwrap_or(host);
    if !valid_name(name) || host == "*.localhost" {
        return Err(invalid(
            "expected an ASCII DNS name or *.domain pattern; use cidr for network IP grants",
        ));
    }
    Ok(())
}

fn matches_host(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some(suffix) => host.ends_with(suffix),
        None => host == pattern,
    }
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| matches!(part, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~:@".contains(&b))
}

fn valid_method(method: &str) -> bool {
    matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    )
}

impl RequestRule {
    fn validate(&mut self) -> io::Result<()> {
        if self.host.is_none()
            && self.path.is_none()
            && self.methods.is_none()
            && self.grpc.is_none()
        {
            return Err(invalid(
                "proxy rule requires a host, path, methods or grpc selector",
            ));
        }
        if let Some(host) = &mut self.host {
            normalize_pattern(host, true)?;
        }
        if let Some(path) = &self.path {
            let prefix = path.strip_suffix('*').filter(|s| s.ends_with('/'));
            if !valid_path(prefix.unwrap_or(path)) {
                return Err(invalid(
                    "proxy path must be an absolute path, optionally ending in /*",
                ));
            }
        }
        if let Some(methods) = &self.methods
            && (methods.is_empty() || !methods.iter().all(|m| valid_method(m)))
        {
            return Err(invalid("empty or unsupported proxy methods"));
        }
        Ok(())
    }

    fn matches(&self, host: &str, path: &str, method: &str, grpc: bool) -> bool {
        self.host.as_deref().is_none_or(|p| matches_host(p, host))
            && self
                .path
                .as_deref()
                .is_none_or(|p| match p.strip_suffix('*') {
                    Some(prefix) => path.starts_with(prefix),
                    None => path == p,
                })
            && self
                .methods
                .as_ref()
                .is_none_or(|list| list.iter().any(|m| m == method))
            && self.grpc.is_none_or(|expected| expected == grpc)
    }
}

// Treat special-use ranges and transition mechanisms as non-public even when
// the OS can route them. Only an explicit CIDR grant may reach those addresses.
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !matches!(
            v4.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
                | [168, 63, 129, 16]
        ),
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            (0x2000..=0x3fff).contains(&segments[0])
                && !matches!(
                    segments,
                    [0x2001, 0..=0x1ff | 0xdb8, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x4f, 0x8000, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

impl Network {
    fn allows_name(&self, name: &str, port: u16) -> bool {
        self.default == Action::Allow || self.allow.iter().any(|grant| {
            matches!(grant, Grant::Host { host, ports } if ports.contains(&port) && matches_host(host, name))
        })
    }

    fn allows_ip(&self, ip: IpAddr, port: u16, approved_name: bool) -> bool {
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
        {
            return false;
        }
        ((approved_name || self.default == Action::Allow) && public_ip(ip))
            || self.allow.iter().any(|grant| {
                matches!(grant, Grant::Cidr { cidr, ports } if ports.contains(&port) && cidr.contains(&ip))
            })
    }
}

impl Rules {
    pub fn resolve(network: Option<Network>, mut proxy: Option<Proxy>) -> io::Result<Option<Self>> {
        let Some(mut network) = network else {
            return if proxy.is_some() {
                Err(invalid("[proxy] requires [network]"))
            } else {
                Ok(None)
            };
        };
        for grant in &mut network.allow {
            let ports = match grant {
                Grant::Host { host, ports } => {
                    normalize_pattern(host, false)?;
                    ports
                }
                Grant::Cidr { cidr, ports } => {
                    if cidr.addr() != cidr.network() {
                        return Err(invalid("network CIDR must have zero host bits"));
                    }
                    ports
                }
            };
            if ports.is_empty() || ports.contains(&0) {
                return Err(invalid("network grants require ports in 1..=65535"));
            }
        }
        if let Some(proxy) = &mut proxy {
            for rule in &mut proxy.rules {
                rule.validate()?;
            }
        }
        if network.default == Action::Deny && network.allow.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self { network, proxy }))
    }

    pub fn explain(&self) {
        println!(
            "network: broker only; default {} (non-public addresses require CIDR)",
            self.network.default.name()
        );
        for grant in &self.network.allow {
            match grant {
                Grant::Host { host, ports } => println!("  allow host {host} ports {ports:?}"),
                Grant::Cidr { cidr, ports } => println!("  allow CIDR {cidr} ports {ports:?}"),
            }
        }
        if let Some(proxy) = &self.proxy {
            println!("proxy: first match; default {}", proxy.default.name());
            for rule in &proxy.rules {
                println!(
                    "  {} host={} path={} methods={} grpc={}",
                    rule.action.name(),
                    rule.host.as_deref().unwrap_or("*"),
                    rule.path.as_deref().unwrap_or("*"),
                    rule.methods
                        .as_ref()
                        .map_or_else(|| "*".into(), |list| list.join(",")),
                    rule.grpc.map_or_else(|| "*".into(), |g| g.to_string())
                );
            }
        } else {
            println!("proxy: no additional request restrictions");
        }
    }

    // The broker must send this same parsed URL, pin only the returned addresses,
    // and never follow redirects or use an ambient proxy.
    pub fn authorize(&self, url: &Url, method: &str, grpc: bool) -> io::Result<Vec<SocketAddr>> {
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || !valid_path(url.path())
        {
            return Err(invalid("invalid HTTP target"));
        }
        if !valid_method(method) || (grpc && method != "POST") {
            return Err(denied("unsupported HTTP method"));
        }
        let port = url
            .port_or_known_default()
            .filter(|p| *p != 0)
            .ok_or_else(|| invalid("invalid port"))?;
        let host = url.host_str().ok_or_else(|| invalid("missing host"))?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let literal = host.parse::<IpAddr>().ok();
        if literal.is_none() && (!valid_name(host) || !self.network.allows_name(host, port)) {
            return Err(denied("network hostname or port denied"));
        }
        if let Some(proxy) = &self.proxy {
            let action = proxy
                .rules
                .iter()
                .find(|r| r.matches(host, url.path(), method, grpc))
                .map_or(proxy.default, |r| r.action);
            if action == Action::Deny {
                return Err(denied("proxy policy denied request"));
            }
        }
        // Authorize the full request before a lookup. An absolute name avoids
        // resolver search suffixes; localhost never goes to a resolver.
        let mut addresses = match literal {
            Some(ip) => vec![SocketAddr::new(ip, port)],
            None if host == "localhost" => vec![
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            ],
            None => (format!("{host}."), port).to_socket_addrs()?.collect(),
        };
        addresses.retain(|addr| self.network.allows_ip(addr.ip(), port, literal.is_none()));
        if addresses.is_empty() {
            return Err(denied("network address or port denied"));
        }
        Ok(addresses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(config: &str) -> Rules {
        toml::from_str(config).unwrap()
    }

    #[test]
    fn offline_and_invalid_policies() {
        assert!(Rules::resolve(None, None).unwrap().is_none());
        assert!(
            Rules::resolve(Some(toml::from_str("").unwrap()), None)
                .unwrap()
                .is_none()
        );
        assert!(Rules::resolve(None, Some(toml::from_str("").unwrap())).is_err());
        for grant in [
            "'example.org'",
            "{host='example.org',port=80}",
            "{host='example.org',cidr='127.0.0.1/32',ports=[80]}",
            "{host='*example.org',ports=[80]}",
            "{host='127.0.0.1',ports=[80]}",
            "{host='example.org',ports=[]}",
            "{host='example.org',ports=[0]}",
            "{cidr='10.1.2.3/8',ports=[80]}",
        ] {
            assert!(
                toml::from_str::<Rules>(&format!("[network]\nallow=[{grant}]")).is_err(),
                "{grant}"
            );
        }
        assert!(
            toml::from_str::<Rules>(
                "[network]\ndefault='allow'\n[proxy]\nrules=[{action='allow'}]"
            )
            .is_err()
        );
        for field in [
            "path='/a*'",
            "methods=[]",
            "methods=['CONNECT']",
            "grpc='yes'",
            "foo=1",
        ] {
            let config =
                format!("[network]\ndefault='allow'\n[proxy]\nrules=[{{action='allow',{field}}}]");
            assert!(toml::from_str::<Rules>(&config).is_err(), "{field}");
        }
    }

    #[test]
    fn hostname_and_cidr_grants_are_distinct() {
        let policy = rules(
            "[network]\nallow=[{host='localhost',ports=[80,81]}, {cidr='127.0.0.1/32',ports=[80,82]}]",
        );
        let allowed = policy
            .authorize(&Url::parse("http://localhost/").unwrap(), "GET", false)
            .unwrap();
        assert_eq!(allowed, [SocketAddr::from((Ipv4Addr::LOCALHOST, 80))]);
        for target in [
            "http://localhost:81/",
            "http://localhost:82/",
            "http://127.0.0.2/",
            "http://127.0.0.1:81/",
        ] {
            assert!(
                policy
                    .authorize(&Url::parse(target).unwrap(), "GET", false)
                    .is_err()
            );
        }
        let literal = Url::parse("http://127.0.0.1:82/").unwrap();
        assert!(policy.authorize(&literal, "GET", false).is_ok());
    }

    #[test]
    fn public_default_does_not_grant_private_or_special_addresses() {
        let policy = rules("[network]\ndefault='allow'");
        for ip in [
            "127.0.0.1",
            "10.2.3.4",
            "100.64.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "fc00::1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
        ] {
            assert!(
                !policy.network.allows_ip(ip.parse().unwrap(), 443, true),
                "{ip}"
            );
        }
        assert!(
            policy
                .network
                .allows_ip("1.1.1.1".parse().unwrap(), 443, false)
        );
        assert!(
            policy
                .network
                .allows_ip("2606:4700:4700::1111".parse().unwrap(), 443, false)
        );
    }

    #[test]
    fn glob_boundaries_and_first_matching_request_rule_survive_wire_format() {
        let policy = rules(
            r#"
            [network]
            allow = [{host='*.Example.org',ports=[443]}, {cidr='::1/128',ports=[443]}]
            [proxy]
            rules = [
                {action='deny', path='/v1/private/*'},
                {action='allow', host='::1', path='/v1/*', methods=['POST'], grpc=true},
            ]
        "#,
        );
        let policy: Rules = serde_json::from_slice(&serde_json::to_vec(&policy).unwrap()).unwrap();
        assert!(policy.network.allows_name("sub.example.org", 443));
        for name in ["example.org", "notexample.org", "example.org.evil"] {
            assert!(!policy.network.allows_name(name, 443));
        }
        let allowed = |path: &str, method, grpc| {
            let url = Url::parse(&format!("https://[::1]{path}")).unwrap();
            policy.authorize(&url, method, grpc).is_ok()
        };
        assert!(allowed("/v1/read?q=x", "POST", true));
        assert!(!allowed("/v1/private/read", "POST", true));
        assert!(!allowed("/v10/read", "POST", true));
        assert!(!allowed("/v1/read", "POST", false));
        assert!(!allowed("/v1/read", "GET", false));
    }

    #[test]
    fn reject_ambiguous_targets_before_routing() {
        let policy = rules("[network]\nallow=[{cidr='127.0.0.1/32',ports=[80]}]");
        for target in [
            "ftp://127.0.0.1:80/",
            "http://user@127.0.0.1/",
            "http://127.0.0.1/#x",
            "http://127.0.0.1/a//b",
            "http://127.0.0.1/a%2fb",
            "http://127.0.0.1/..;x/b",
        ] {
            assert!(
                policy
                    .authorize(&Url::parse(target).unwrap(), "GET", false)
                    .is_err(),
                "{target}"
            );
        }
        for method in ["CONNECT", "TRACE", "get"] {
            assert!(
                policy
                    .authorize(&Url::parse("http://127.0.0.1/").unwrap(), method, false)
                    .is_err()
            );
        }
    }
}
