//! Linux policy routes owned by one TUN session.
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use ip_network::IpNetwork;
use rvpn_split_tunnel::RoutingDecision;

const TABLE: &str = "25381";
const PRIORITY: &str = "10000";
const LAN_V4: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
];
const LAN_V6: [&str; 6] = [
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "::ffff:0:0/96",
];

fn ip(args: &[&str]) -> Result<String> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .context("Run iproute2")?;
    ensure!(
        output.status.success(),
        "ip {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?)
}

pub fn private(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast()
}

pub fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => private(v4),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
        }
    }
}

fn covers(outer: IpNetwork, inner: IpNetwork) -> bool {
    outer.is_ipv4() == inner.is_ipv4()
        && outer.netmask() <= inner.netmask()
        && outer.contains(inner.network_address())
}

fn host_cidr(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

fn family_flag(address: IpAddr) -> &'static str {
    if address.is_ipv4() { "-4" } else { "-6" }
}

fn preferred_route(
    decisions: impl Iterator<Item = RoutingDecision> + Clone,
) -> Option<RoutingDecision> {
    [
        RoutingDecision::Block,
        RoutingDecision::Tunnel,
        RoutingDecision::Bypass,
    ]
    .into_iter()
    .find(|decision| decisions.clone().any(|route| route == *decision))
}

struct State {
    endpoints: HashSet<IpAddr>,
    leases: HashMap<IpAddr, HashMap<String, (RoutingDecision, Instant)>>,
    installed: HashMap<IpAddr, RoutingDecision>,
}

pub struct Routes {
    device: String,
    selected: Vec<IpNetwork>,
    direct: Vec<IpNetwork>,
    forced: Vec<IpNetwork>,
    full_unknown: bool,
    has_v6: bool,
    active: bool,
    marker: PathBuf,
    _lock: fslock::LockFile,
    state: Mutex<State>,
}

impl Routes {
    pub fn new(
        device: &str,
        routes: &[String],
        direct: Vec<IpNetwork>,
        forced: Vec<IpNetwork>,
        full_unknown: bool,
    ) -> Result<Self> {
        let selected: Vec<IpNetwork> = routes
            .iter()
            .map(|route| route.parse())
            .collect::<Result<_, _>>()?;
        ensure!(
            selected.iter().any(|network| matches!(network, IpNetwork::V4(_))),
            "Desktop TUN requires at least one IPv4 route"
        );
        let has_v6 = selected.iter().any(|network| matches!(network, IpNetwork::V6(_)));
        ensure!(
            device
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)),
            "Unsupported TUN interface name"
        );
        let mut lock = fslock::LockFile::open("/run/rvpn-tun-routes.lock")?;
        ensure!(
            lock.try_lock()?,
            "Another rVPN session is managing TUN routes"
        );
        for flag in if has_v6 { &["-4", "-6"][..] } else { &["-4"][..] } {
            let rules = ip(&[flag, "rule", "show"])?;
            ensure!(
                !rules
                    .lines()
                    .any(|line| line.starts_with(&format!("{PRIORITY}:"))
                        || line.split_whitespace().any(|word| word == TABLE)),
                "TUN routing table or priority already in use ({flag})"
            );
            let existing = Command::new("ip")
                .args([flag, "route", "show", "table", TABLE])
                .output()?;
            ensure!(
                existing.stdout.is_empty(),
                "TUN routing table already contains routes ({flag})"
            );
        }
        let marker = route_marker()?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)?;
        Ok(Self {
            marker,
            device: device.into(),
            selected,
            direct,
            forced,
            full_unknown,
            has_v6,
            active: false,
            _lock: lock,
            state: Mutex::new(State {
                endpoints: HashSet::new(),
                leases: HashMap::new(),
                installed: HashMap::new(),
            }),
        })
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.has_v6
    }

    // Block decisions are enforced by Linux prohibit routes.
    pub(crate) fn blocked(&self, _: IpAddr) -> bool { false }

    fn build_family_batch(&self, ipv6: bool, endpoints: &HashSet<IpAddr>) -> String {
        let mut routes = String::new();
        let lan_list: &[&str] = if ipv6 { &LAN_V6 } else { &LAN_V4 };
        let lan: Vec<IpNetwork> = lan_list.iter().map(|cidr| cidr.parse().unwrap()).collect();
        let matches_family = |net: &&IpNetwork| net.is_ipv6() == ipv6;

        if self.full_unknown {
            for scope in self.selected.iter().filter(matches_family) {
                if lan.iter().any(|network| covers(*network, *scope)) {
                    continue;
                }
                routes.push_str(&format!(
                    "route replace {scope} dev {} table {TABLE}\n",
                    self.device
                ));
            }
        }
        for bypass in self.direct.iter().filter(matches_family) {
            if !self
                .forced
                .iter()
                .filter(matches_family)
                .any(|forced| covers(*forced, *bypass))
            {
                routes.push_str(&format!("route replace throw {bypass} table {TABLE}\n"));
            }
        }
        for forced in self.forced.iter().filter(matches_family) {
            for scope in self.selected.iter().filter(matches_family) {
                let route = if covers(*scope, *forced) {
                    *forced
                } else if covers(*forced, *scope) {
                    *scope
                } else {
                    continue;
                };
                if lan.iter().any(|network| covers(*network, route)) {
                    continue;
                }
                routes.push_str(&format!(
                    "route replace {route} dev {} table {TABLE}\n",
                    self.device
                ));
            }
        }
        for lan in lan {
            // Protect these even when an operator supplies a force-tunnel rule.
            routes.push_str(&format!("route replace throw {lan} table {TABLE}\n"));
        }
        for &address in endpoints {
            if address.is_ipv6() == ipv6 {
                routes.push_str(&format!(
                    "route replace throw {} table {TABLE}\n",
                    host_cidr(address)
                ));
            }
        }
        routes
    }

    fn apply_batch(flag: &str, routes: &str) -> Result<()> {
        if routes.is_empty() {
            return Ok(());
        }
        let mut child = Command::new("ip")
            .args([flag, "-batch", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let write = child
            .stdin
            .take()
            .context("Open ip batch input")?
            .write_all(routes.as_bytes());
        let output = child.wait_with_output()?;
        ensure!(
            output.status.success(),
            "Install TUN routes ({flag}): {}",
            String::from_utf8_lossy(&output.stderr)
        );
        write?;
        Ok(())
    }

    pub fn activate(&mut self) -> Result<()> {
        // A dedicated table lets the kernel retain the original routes and lets
        // teardown delete only rVPN-owned state. A throw falls through to main.
        let endpoints = self.state.get_mut().unwrap_or_else(|e| e.into_inner()).endpoints.clone();
        let routes_v4 = self.build_family_batch(false, &endpoints);
        Self::apply_batch("-4", &routes_v4)?;
        ip(&["-4", "rule", "add", "priority", PRIORITY, "lookup", TABLE])?;
        if self.has_v6 {
            let routes_v6 = self.build_family_batch(true, &endpoints);
            Self::apply_batch("-6", &routes_v6)?;
            ip(&["-6", "rule", "add", "priority", PRIORITY, "lookup", TABLE])?;
        }
        self.active = true;
        Ok(())
    }

    pub fn pin(&self, address: IpAddr) -> Result<()> {
        if address.is_ipv6() && !self.has_v6 {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.endpoints.contains(&address) {
            self.replace(address, RoutingDecision::Bypass)?;
            state.endpoints.insert(address);
        }
        Ok(())
    }

    pub fn remember(
        &self,
        host: &str,
        ips: &[IpAddr],
        decision: RoutingDecision,
        ttl: Duration,
    ) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for &address in ips {
            if address.is_ipv6() && !self.has_v6 {
                continue;
            }
            if private_ip(address)
                || state.endpoints.contains(&address)
                || !self.selected.iter().any(|range| range.contains(address))
            {
                continue;
            }
            ensure!(
                state.leases.len() < 4096 || state.leases.contains_key(&address),
                "TUN DNS route cache is full"
            );
            let leases = state.leases.entry(address).or_default();
            ensure!(
                leases.len() < 64 || leases.contains_key(host),
                "Too many DNS names share {address}"
            );
            leases.insert(host.to_ascii_lowercase(), (decision, Instant::now() + ttl));
            self.refresh(&mut state, address)?;
        }
        Ok(())
    }

    fn replace(&self, address: IpAddr, decision: RoutingDecision) -> Result<()> {
        let flag = family_flag(address);
        let host = host_cidr(address);
        match decision {
            RoutingDecision::Tunnel => ip(&[
                flag,
                "route",
                "replace",
                &host,
                "dev",
                &self.device,
                "table",
                TABLE,
            ])?,
            RoutingDecision::Bypass => {
                ip(&[flag, "route", "replace", "throw", &host, "table", TABLE])?
            }
            RoutingDecision::Block => {
                ip(&[flag, "route", "replace", "prohibit", &host, "table", TABLE])?
            }
        };
        Ok(())
    }

    fn refresh(&self, state: &mut State, address: IpAddr) -> Result<()> {
        let leases = state
            .leases
            .get_mut(&address)
            .context("Missing DNS route lease")?;
        leases.retain(|_, (_, expires)| *expires > Instant::now());
        if state.endpoints.contains(&address) {
            state.installed.remove(&address);
        } else if let Some(decision) = preferred_route(leases.values().map(|(route, _)| *route)) {
            if state.installed.get(&address) != Some(&decision) {
                self.replace(address, decision)?;
                state.installed.insert(address, decision);
            }
        } else if state.installed.contains_key(&address) {
            let host: IpNetwork = host_cidr(address).parse()?;
            let covered_by_force = self.forced.iter().any(|net| net.contains(address));
            if self.forced.contains(&host) || (self.selected.contains(&host) && covered_by_force) {
                self.replace(address, RoutingDecision::Tunnel)?;
            } else if self.direct.contains(&host) && !covered_by_force {
                self.replace(address, RoutingDecision::Bypass)?;
            } else if self.full_unknown && self.selected.contains(&host) {
                self.replace(address, RoutingDecision::Tunnel)?;
            } else {
                ip(&[family_flag(address), "route", "del", &host.to_string(), "table", TABLE])?;
            }
            state.installed.remove(&address);
        }
        if leases.is_empty() {
            state.leases.remove(&address);
        }
        Ok(())
    }

    pub async fn expire(&self) -> Result<()> {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let expired: Vec<_> = state
                .leases
                .iter()
                .filter_map(|(ip, leases)| {
                    leases
                        .values()
                        .any(|(_, expiry)| *expiry <= Instant::now())
                        .then_some(*ip)
                })
                .collect();
            for address in expired {
                self.refresh(&mut state, address)?;
            }
        }
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if self.active {
            if let Err(error) = ip(&["-4", "rule", "del", "priority", PRIORITY, "lookup", TABLE]) {
                tracing::error!(%error, "Failed to restore IPv4 routing policy");
            }
            if self.has_v6 {
                if let Err(error) = ip(&["-6", "rule", "del", "priority", PRIORITY, "lookup", TABLE]) {
                    tracing::error!(%error, "Failed to restore IPv6 routing policy");
                }
            }
        }
        let v4_clean = ip(&["-4", "route", "flush", "table", TABLE]).is_ok()
            && ip(&["-4", "rule", "show"]).is_ok_and(|rules| !owns_rule(&rules));
        let v6_clean = !self.has_v6
            || (ip(&["-6", "route", "flush", "table", TABLE]).is_ok()
                && ip(&["-6", "rule", "show"]).is_ok_and(|rules| !owns_rule(&rules)));
        if v4_clean && v6_clean {
            let _ = std::fs::remove_file(&self.marker);
        }
    }
}

fn route_marker() -> Result<PathBuf> {
    let namespace = std::fs::metadata("/proc/self/ns/net")?.ino();
    Ok(PathBuf::from(format!(
        "/run/rvpn-tun-{namespace}-{TABLE}.owned"
    )))
}

fn owns_rule(rules: &str) -> bool {
    rules.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("10000:") && words.eq(["from", "all", "lookup", TABLE])
    })
}

/// Recover owned state from an interrupted session before starting either network mode.
pub fn recover() -> Result<()> {
    let marker = route_marker()?;
    if marker.try_exists()? {
        let mut lock = fslock::LockFile::open("/run/rvpn-tun-routes.lock")?;
        if lock.try_lock()? && marker.try_exists()? {
            for flag in ["-4", "-6"] {
                if let Ok(rules) = ip(&[flag, "rule", "show"]) {
                    if owns_rule(&rules) {
                        let _ = ip(&[flag, "rule", "del", "priority", PRIORITY, "lookup", TABLE]);
                    }
                }
                // A closed TUN device can already have removed the last table entry.
                if let Ok(out) = Command::new("ip")
                    .args([flag, "route", "show", "table", TABLE])
                    .output()
                {
                    if !out.stdout.is_empty() {
                        let _ = ip(&[flag, "route", "flush", "table", TABLE]);
                    }
                }
            }
            std::fs::remove_file(marker)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_routes_are_not_conflated_with_public_172_addresses() {
        for address in ["10.8.0.1", "172.16.0.1", "172.31.254.1", "192.168.1.1"] {
            assert!(private(address.parse().unwrap()));
        }
        for address in ["172.15.0.1", "172.32.0.1", "192.169.1.1"] {
            assert!(!private(address.parse().unwrap()));
        }
        let lan: IpNetwork = "172.16.0.0/12".parse().unwrap();
        assert!(covers(lan, "172.20.0.0/16".parse().unwrap()));
        assert!(!covers(lan, "172.0.0.0/8".parse().unwrap()));
    }

    #[test]
    fn shared_dns_address_prefers_tunnel_over_direct() {
        use RoutingDecision::*;
        assert_eq!(preferred_route([Bypass, Tunnel].into_iter()), Some(Tunnel));
        assert_eq!(
            preferred_route([Tunnel, Bypass, Block].into_iter()),
            Some(Block)
        );
        assert_eq!(preferred_route([Bypass].into_iter()), Some(Bypass));
        assert_eq!(preferred_route(std::iter::empty()), None);
    }

    #[test]
    fn private_ip_filters_ipv6_local_ranges() {
        for addr in ["::1", "::", "fe80::1", "fc00::1", "fd00:200::2", "ff02::1"] {
            assert!(private_ip(addr.parse().unwrap()), "{addr}");
        }
        for addr in ["2001:4860:4860::8888", "2606:4700:4700::1111"] {
            assert!(!private_ip(addr.parse().unwrap()), "{addr}");
        }
    }
}
