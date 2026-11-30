//! Manage disjoint IPv4 and IPv6 capture prefixes on a session-owned virtual interface.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{ensure, Context, Result};
use ip_network::{IpNetwork, Ipv4Network as Net, Ipv6Network as Net6};
use rvpn_split_tunnel::RoutingDecision;
#[cfg(windows)]
#[path = "windows_tun_routes.rs"]
mod platform;
#[cfg(windows)]
use platform::route;
#[cfg(windows)]
pub(crate) use platform::wait_for_address;

#[cfg(target_os = "macos")]
fn route(index: u32, peer: IpAddr, net: IpNetwork, add: bool) -> Result<()> {
    let mut entry = route_manager::Route::new(net.network_address(), net.netmask())
        .with_if_index(index);
    if !peer.is_unspecified() {
        entry = entry.with_gateway(peer);
    }
    let mut manager = route_manager::RouteManager::new()?;
    if add {
        manager.add(&entry)
    } else {
        manager.delete(&entry)
    }
    .with_context(|| {
        format!(
            "{} utun route {net} via {peer} on interface {index}",
            if add { "Add" } else { "Delete" }
        )
    })
}

const LOCAL: [&str; 8] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const LOCAL_V6: [&str; 7] = [
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "100::/64",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn v4(networks: &[IpNetwork]) -> impl Iterator<Item = Net> + '_ {
    networks.iter().filter_map(|net| match net {
        IpNetwork::V4(net) => Some(*net),
        _ => None,
    })
}

fn v6(networks: &[IpNetwork]) -> impl Iterator<Item = Net6> + '_ {
    networks.iter().filter_map(|net| match net {
        IpNetwork::V6(net) => Some(*net),
        _ => None,
    })
}

#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
enum Bound128 {
    Addr(u128),
    End,
}

fn summarize_v6_range(mut first: u128, last: u128) -> Vec<Net6> {
    let mut out = Vec::new();
    while first <= last {
        let mut host_bits = first.trailing_zeros();
        while host_bits > 0 {
            let max_end = if host_bits == 128 {
                u128::MAX
            } else {
                first.saturating_add((1u128 << host_bits) - 1)
            };
            if max_end <= last {
                break;
            }
            host_bits -= 1;
        }
        let prefix = (128 - host_bits) as u8;
        out.push(Net6::new(first.into(), prefix).expect("aligned IPv6 prefix"));
        if host_bits == 128 {
            break;
        }
        let Some(next) = first.checked_add(1u128 << host_bits) else {
            break;
        };
        first = next;
    }
    out
}

// Sweep all IPv6 prefix boundaries once, using Bound128::End for 2^128.
fn capture_policy_v6(
    selected: &[Net6],
    direct: &[IpNetwork],
    forced: &[IpNetwork],
    full: bool,
    local: &[Net6],
) -> HashSet<Net6> {
    let mut events = BTreeMap::<Bound128, [i32; 4]>::new();
    let mut record = |net: Net6, kind: usize| {
        let start = Bound128::Addr(u128::from(net.network_address()));
        let end = u128::from(net.last_address())
            .checked_add(1)
            .map_or(Bound128::End, Bound128::Addr);
        events.entry(start).or_default()[kind] += 1;
        events.entry(end).or_default()[kind] -= 1;
    };
    for &net in selected {
        record(net, 0);
    }
    for net in v6(direct) {
        record(net, 1);
    }
    for net in v6(forced) {
        record(net, 2);
    }
    for &net in local {
        record(net, 3);
    }
    let mut counts = [0; 4];
    let mut start: Option<u128> = None;
    let mut result = HashSet::new();
    for (point, changes) in events {
        for (count, delta) in counts.iter_mut().zip(changes) {
            *count += delta;
        }
        let capture =
            counts[0] > 0 && counts[3] == 0 && (counts[2] > 0 || (full && counts[1] == 0));
        if capture {
            if let Bound128::Addr(addr) = point {
                start.get_or_insert(addr);
            }
        } else if let Some(first) = start.take() {
            let last = match point {
                Bound128::Addr(addr) => addr - 1,
                Bound128::End => u128::MAX,
            };
            result.extend(summarize_v6_range(first, last));
        }
    }
    result
}

fn covering_v6(nets: &HashSet<Net6>, ip: Ipv6Addr) -> Option<Net6> {
    std::iter::successors(Some(Net6::from(ip)), Net6::supernet).find(|net| nets.contains(net))
}

fn host_change_v6(nets: &HashSet<Net6>, ip: Ipv6Addr, capture: bool) -> (Vec<Net6>, Vec<Net6>) {
    let host = Net6::from(ip);
    let mut add = Vec::new();
    let mut remove = Vec::new();
    match (covering_v6(nets, ip), capture) {
        (Some(mut net), false) => {
            remove.push(net);
            while net != host {
                for child in net.subnets() {
                    if child.contains(ip) {
                        net = child;
                    } else {
                        add.push(child);
                    }
                }
            }
        }
        (None, true) => {
            let mut net = host;
            while let Some(parent) = net.supernet() {
                let sibling = parent.subnets().find(|child| *child != net).unwrap();
                if !nets.contains(&sibling) {
                    break;
                }
                remove.push(sibling);
                net = parent;
            }
            add.push(net);
        }
        _ => {}
    }
    (add, remove)
}

// Sweep all prefix boundaries once, including 2^32 for the end of /0.
fn capture_policy(
    selected: &[Net],
    direct: &[IpNetwork],
    forced: &[IpNetwork],
    full: bool,
    local: &[Net],
) -> HashSet<Net> {
    let mut events = BTreeMap::<u64, [i32; 4]>::new();
    let mut record = |net: Net, kind: usize| {
        let start = u32::from(net.network_address()) as u64;
        let end = u32::from(net.broadcast_address()) as u64 + 1;
        events.entry(start).or_default()[kind] += 1;
        events.entry(end).or_default()[kind] -= 1;
    };
    for &net in selected {
        record(net, 0);
    }
    for net in v4(direct) {
        record(net, 1);
    }
    for net in v4(forced) {
        record(net, 2);
    }
    for &net in local {
        record(net, 3);
    }
    let mut counts = [0; 4];
    let mut start = None;
    let mut result = HashSet::new();
    for (point, changes) in events {
        for (count, delta) in counts.iter_mut().zip(changes) {
            *count += delta;
        }
        let capture =
            counts[0] > 0 && counts[3] == 0 && (counts[2] > 0 || (full && counts[1] == 0));
        if capture {
            start.get_or_insert(point as u32);
        } else if let Some(first) = start.take() {
            result.extend(Net::summarize_address_range(
                first.into(),
                ((point - 1) as u32).into(),
            ));
        }
    }
    result
}

fn covering(nets: &HashSet<Net>, ip: Ipv4Addr) -> Option<Net> {
    std::iter::successors(Some(Net::from(ip)), Net::supernet).find(|net| nets.contains(net))
}

// Keep prefixes disjoint. Carve a single host out of the containing route,
// or coalesce adjacent siblings when restoring it after DNS expiry.
fn host_change(nets: &HashSet<Net>, ip: Ipv4Addr, capture: bool) -> (Vec<Net>, Vec<Net>) {
    let host = Net::from(ip);
    let mut add = Vec::new();
    let mut remove = Vec::new();
    match (covering(nets, ip), capture) {
        (Some(mut net), false) => {
            remove.push(net);
            while net != host {
                for child in net.subnets() {
                    if child.contains(ip) {
                        net = child;
                    } else {
                        add.push(child);
                    }
                }
            }
        }
        (None, true) => {
            let mut net = host;
            while let Some(parent) = net.supernet() {
                let sibling = parent.subnets().find(|child| *child != net).unwrap();
                if !nets.contains(&sibling) {
                    break;
                }
                remove.push(sibling);
                net = parent;
            }
            add.push(net);
        }
        _ => {}
    }
    (add, remove)
}

#[derive(Default)]
struct State {
    owned: HashSet<Net>,
    owned_v6: HashSet<Net6>,
    pins: HashSet<IpAddr>,
    leases: HashMap<IpAddr, HashMap<String, (RoutingDecision, Instant)>>,
    failed: bool,
}

pub struct Routes {
    index: u32,
    gateway: Ipv4Addr,
    gateway_v6: Ipv6Addr,
    selected: Vec<Net>,
    selected_v6: Vec<Net6>,
    local: Vec<Net>,
    local_v6: Vec<Net6>,
    base: HashSet<Net>,
    base_v6: HashSet<Net6>,
    active: bool,
    state: Mutex<State>,
    has_blocked: std::sync::atomic::AtomicBool,
    blocked: std::sync::RwLock<HashSet<IpAddr>>,
}

impl Routes {
    pub fn new(
        (index, gateway, gateway_v6): (u32, Ipv4Addr, Option<Ipv6Addr>),
        routes: &[String],
        direct: Vec<IpNetwork>,
        forced: Vec<IpNetwork>,
        full: bool,
    ) -> Result<Self> {
        let mut selected = Vec::new();
        let mut selected_v6 = Vec::new();
        for s in routes {
            match s
                .parse::<IpNetwork>()
                .context("Desktop TUN routes must be valid IPv4 or IPv6 CIDRs")?
            {
                IpNetwork::V4(net) => selected.push(net),
                IpNetwork::V6(net) => selected_v6.push(net),
            }
        }
        ensure!(
            !selected.is_empty(),
            "Desktop TUN requires at least one IPv4 route"
        );
        let local: Vec<Net> = LOCAL.iter().map(|s| s.parse().unwrap()).collect();
        let local_v6: Vec<Net6> = LOCAL_V6.iter().map(|s| s.parse().unwrap()).collect();
        let base = capture_policy(&selected, &direct, &forced, full, &local);
        let base_v6 = capture_policy_v6(&selected_v6, &direct, &forced, full, &local_v6);
        Ok(Self {
            index,
            gateway,
            gateway_v6: gateway_v6.unwrap_or(Ipv6Addr::UNSPECIFIED),
            selected,
            selected_v6,
            local,
            local_v6,
            base,
            base_v6,
            active: false,
            state: Mutex::default(),
            has_blocked: std::sync::atomic::AtomicBool::new(false),
            blocked: std::sync::RwLock::default(),
        })
    }

    pub fn ipv6_enabled(&self) -> bool {
        !self.selected_v6.is_empty()
    }

    pub fn activate(&mut self) -> Result<()> {
        let state = self.state.get_mut().unwrap();
        let mut desired = self.base.clone();
        let mut desired_v6 = self.base_v6.clone();
        for &ip in &state.pins {
            match ip {
                IpAddr::V4(v4) => {
                    let (add, remove) = host_change(&desired, v4, false);
                    for net in remove {
                        desired.remove(&net);
                    }
                    desired.extend(add);
                }
                IpAddr::V6(v6) if !self.selected_v6.is_empty() => {
                    let (add, remove) = host_change_v6(&desired_v6, v6, false);
                    for net in remove {
                        desired_v6.remove(&net);
                    }
                    desired_v6.extend(add);
                }
                IpAddr::V6(_) => {}
            }
        }
        for net in desired {
            route(self.index, self.gateway.into(), IpNetwork::V4(net), true)?;
            state.owned.insert(net);
        }
        for net in desired_v6 {
            route(self.index, self.gateway_v6.into(), IpNetwork::V6(net), true)?;
            state.owned_v6.insert(net);
        }
        self.active = true;
        Ok(())
    }

    fn set_capture(&self, state: &mut State, ip: IpAddr, capture: bool) -> Result<()> {
        ensure!(!state.failed, "Desktop TUN route update previously failed");
        match ip {
            IpAddr::V4(v4) => {
                let (add, remove) = host_change(&state.owned, v4, capture);
                // Populate the replacement prefixes before deleting the old coverage.
                for net in add {
                    route(self.index, self.gateway.into(), IpNetwork::V4(net), true)
                        .inspect_err(|_| state.failed = true)?;
                    state.owned.insert(net);
                }
                for net in remove {
                    route(self.index, self.gateway.into(), IpNetwork::V4(net), false)
                        .inspect_err(|_| state.failed = true)?;
                    state.owned.remove(&net);
                }
            }
            IpAddr::V6(v6) => {
                if self.selected_v6.is_empty() {
                    return Ok(());
                }
                let (add, remove) = host_change_v6(&state.owned_v6, v6, capture);
                for net in add {
                    route(self.index, self.gateway_v6.into(), IpNetwork::V6(net), true)
                        .inspect_err(|_| state.failed = true)?;
                    state.owned_v6.insert(net);
                }
                for net in remove {
                    route(self.index, self.gateway_v6.into(), IpNetwork::V6(net), false)
                        .inspect_err(|_| state.failed = true)?;
                    state.owned_v6.remove(&net);
                }
            }
        }
        Ok(())
    }

    pub fn pin(&self, address: IpAddr) -> Result<()> {
        if address.is_ipv6() && self.selected_v6.is_empty() {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap();
        if state.pins.contains(&address) {
            return Ok(());
        }
        if self.active {
            self.set_capture(&mut state, address, false)?;
        }
        state.pins.insert(address);
        {
            let mut blocked = self.blocked.write().unwrap_or_else(|e| e.into_inner());
            if blocked.remove(&address) {
                self.has_blocked
                    .store(!blocked.is_empty(), std::sync::atomic::Ordering::Release);
            }
        }
        state.leases.remove(&address);
        Ok(())
    }

    pub fn remember(
        &self,
        host: &str,
        ips: &[IpAddr],
        decision: RoutingDecision,
        ttl: Duration,
    ) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        for &address in ips {
            if state.pins.contains(&address) {
                continue;
            }
            let in_scope = match address {
                IpAddr::V4(ip) => {
                    !self.local.iter().any(|n| n.contains(ip))
                        && self.selected.iter().any(|n| n.contains(ip))
                }
                IpAddr::V6(ip) => {
                    !self.selected_v6.is_empty()
                        && !self.local_v6.iter().any(|n| n.contains(ip))
                        && self.selected_v6.iter().any(|n| n.contains(ip))
                }
            };
            if !in_scope {
                continue;
            }
            ensure!(
                state.leases.len() < 4096 || state.leases.contains_key(&address),
                "TUN DNS route cache is full"
            );
            let leases = state.leases.entry(address).or_default();
            let name = host.to_ascii_lowercase();
            ensure!(
                leases.len() < 64 || leases.contains_key(&name),
                "Too many DNS names share {address}"
            );
            leases.insert(name, (decision, now + ttl));
            self.refresh(&mut state, address, now)?;
        }
        Ok(())
    }

    fn refresh(&self, state: &mut State, ip: IpAddr, now: Instant) -> Result<()> {
        let leases = state.leases.get_mut(&ip).unwrap();
        leases.retain(|_, (_, until)| *until > now);
        let decision = [
            RoutingDecision::Block,
            RoutingDecision::Tunnel,
            RoutingDecision::Bypass,
        ]
        .into_iter()
        .find(|d| leases.values().any(|(rule, _)| rule == d));
        if leases.is_empty() {
            state.leases.remove(&ip);
        }
        {
            let mut blocked = self.blocked.write().unwrap_or_else(|e| e.into_inner());
            if decision == Some(RoutingDecision::Block) {
                blocked.insert(ip);
            } else {
                blocked.remove(&ip);
            }
            self.has_blocked
                .store(!blocked.is_empty(), std::sync::atomic::Ordering::Release);
        }
        let capture = decision.map_or_else(
            || match ip {
                IpAddr::V4(v4) => covering(&self.base, v4).is_some(),
                IpAddr::V6(v6) => covering_v6(&self.base_v6, v6).is_some(),
            },
            |d| d != RoutingDecision::Bypass,
        );
        self.set_capture(state, ip, capture)
    }

    pub(crate) fn blocked(&self, ip: IpAddr) -> bool {
        if !self.has_blocked.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        self.blocked
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&ip)
    }

    pub async fn expire(&self) -> Result<()> {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            timer.tick().await;
            let mut state = self.state.lock().unwrap();
            ensure!(!state.failed, "Desktop TUN routes need to be reinstalled");
            let now = Instant::now();
            let expired: Vec<_> = state
                .leases
                .iter()
                .filter(|(_, leases)| leases.values().any(|(_, end)| *end <= now))
                .map(|(ip, _)| *ip)
                .collect();
            for ip in expired {
                self.refresh(&mut state, ip, now)?;
            }
        }
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        for net in state.owned.drain() {
            if let Err(error) = route(self.index, self.gateway.into(), IpNetwork::V4(net), false) {
                tracing::warn!(%error, "Failed to remove Desktop TUN IPv4 route");
            }
        }
        for net in state.owned_v6.drain() {
            if let Err(error) = route(self.index, self.gateway_v6.into(), IpNetwork::V6(net), false) {
                tracing::warn!(%error, "Failed to remove Desktop TUN IPv6 route");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_intersects_selected_scope_with_policy_and_protects_lan() {
        let selected = ["0.0.0.0/1".parse().unwrap()];
        let direct = ["8.0.0.0/8".parse().unwrap()];
        let force = ["8.8.0.0/16".parse().unwrap(), "10.0.0.0/8".parse().unwrap()];
        let lan = LOCAL.map(|s| s.parse().unwrap());
        for full in [true, false] {
            let policy = capture_policy(&selected, &direct, &force, full, &lan);
            for (ip, expected) in [
                ("1.1.1.1", full),
                ("8.8.8.8", true),
                ("8.9.8.8", false),
                ("10.0.0.42", false),
                ("127.0.0.1", false),
                ("203.0.113.1", false),
            ] {
                assert_eq!(
                    covering(&policy, ip.parse().unwrap()).is_some(),
                    expected,
                    "{ip}"
                );
            }
        }
    }

    #[test]
    fn pinning_and_restoring_hosts_preserves_adjacent_destinations() {
        let original = HashSet::from(["198.51.100.0/24".parse().unwrap()]);
        let mut routes = original.clone();
        let mut bypass = HashSet::new();
        for (last, capture) in [
            (0, false),
            (255, false),
            (42, false),
            (42, false),
            (43, false),
            (42, true),
            (0, true),
            (255, true),
            (43, true),
        ] {
            let ip = Ipv4Addr::new(198, 51, 100, last);
            if capture {
                bypass.remove(&ip);
            } else {
                bypass.insert(ip);
            }
            let (add, remove) = host_change(&routes, ip, capture);
            for net in remove {
                assert!(routes.remove(&net));
            }
            routes.extend(add);
            for n in 0..=255 {
                let candidate = Ipv4Addr::new(198, 51, 100, n);
                assert_eq!(
                    covering(&routes, candidate).is_some(),
                    !bypass.contains(&candidate)
                );
            }
        }
        assert_eq!(routes, original);
    }

    #[test]
    fn capture_v6_protects_local_and_carves_pinned_hosts() {
        let selected = ["::/0".parse().unwrap()];
        let direct = ["2001:db8:1::/48".parse().unwrap()];
        let force = ["2001:db8:1:2::/64".parse().unwrap(), "fc00::/7".parse().unwrap()];
        let local: Vec<Net6> = LOCAL_V6.iter().map(|s| s.parse().unwrap()).collect();
        let mut policy = capture_policy_v6(&selected, &direct, &force, true, &local);
        for (ip, expected) in [
            ("2606:4700:4700::1111", true),
            ("2001:db8:1:2::5", true),
            ("2001:db8:1:3::5", false),
            ("fd00:200::2", false),
            ("fe80::1", false),
            ("::1", false),
        ] {
            assert_eq!(
                covering_v6(&policy, ip.parse().unwrap()).is_some(),
                expected,
                "{ip}"
            );
        }
        let endpoint: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let (add, remove) = host_change_v6(&policy, endpoint, false);
        for net in remove {
            assert!(policy.remove(&net));
        }
        policy.extend(add);
        assert!(covering_v6(&policy, endpoint).is_none());
        assert!(covering_v6(&policy, "2606:4700:4700::1001".parse().unwrap()).is_some());
    }

    #[tokio::test]
    #[ignore = "requires root on macOS or Administrator and wintun.dll on Windows"]
    async fn desktop_route_lifecycle() {
        use crate::{config::TunConfig, tun::TunDevice};
        #[cfg(windows)]
        use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;
        #[cfg(windows)]
        let config = TunConfig {
            interface_name: Some(format!("rvpn-test-{}", std::process::id())),
            ..Default::default()
        };
        #[cfg(windows)]
        let device = TunDevice::create_with_ip(&config, "192.0.2.123/32").unwrap();
        #[cfg(target_os = "macos")]
        let device = TunDevice::create_with_peer(
            &TunConfig::default(),
            "192.0.2.123/32",
            Some("192.0.2.1".parse().unwrap()),
        )
        .unwrap();
        let index = device.index().unwrap();
        #[cfg(windows)]
        wait_for_address(index, "192.0.2.123".parse::<Ipv4Addr>().unwrap().into())
            .await
            .unwrap();
        let target = Ipv4Addr::new(198, 51, 100, 42);
        #[cfg(windows)]
        let best = |ip: Ipv4Addr| {
            use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;
            let addr = platform::sockaddr(ip.into());
            let mut found = 0;
            assert_eq!(
                unsafe { GetBestInterfaceEx((&addr as *const SOCKADDR_INET).cast(), &mut found) },
                0
            );
            found
        };
        #[cfg(target_os = "macos")]
        let best = |ip: Ipv4Addr| {
            let result = std::process::Command::new("/sbin/route")
                .args(["-n", "get", &ip.to_string()])
                .output()
                .unwrap();
            assert!(result.status.success());
            let info = String::from_utf8(result.stdout).unwrap();
            let name = info
                .lines()
                .find_map(|line| line.trim().strip_prefix("interface:"))
                .unwrap()
                .trim();
            let name = std::ffi::CString::new(name).unwrap();
            unsafe { libc::if_nametoindex(name.as_ptr()) }
        };
        let physical = best(target);
        assert_ne!(physical, index);
        let mut routes = Routes::new(
            (index, "192.0.2.1".parse().unwrap(), None),
            &["198.51.100.40/30".into()],
            vec![],
            vec![],
            true,
        )
        .unwrap();
        routes.activate().unwrap();
        assert_eq!(best(target), index);
        // Exchange a UDP datagram with a synthetic peer entirely on this adapter.
        let udp = tokio::net::UdpSocket::bind("192.0.2.123:0").await.unwrap();
        udp.send_to(b"rvpn-tun-test", (target, 43211))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let mut packet = device.read_packet().await.unwrap();
                if packet.len() < 28
                    || packet[0] != 0x45
                    || packet[9] != 17
                    || packet[16..20] != target.octets()
                    || &packet[28..] != b"rvpn-tun-test"
                {
                    continue;
                }
                for n in 0..4 {
                    packet.swap(12 + n, 16 + n);
                }
                packet.swap(20, 22);
                packet.swap(21, 23);
                packet[26..28].fill(0); // IPv4 UDP checksum is optional.
                device.write_packet(&packet).await.unwrap();
                break;
            }
            let mut buffer = [0; 32];
            let (n, from) = udp.recv_from(&mut buffer).await.unwrap();
            assert_eq!(from.ip(), IpAddr::V4(target));
            assert_eq!(&buffer[..n], b"rvpn-tun-test");
        })
        .await
        .expect("TUN UDP round trip timed out");
        routes
            .remember(
                "direct.test",
                &[target.into()],
                RoutingDecision::Bypass,
                Duration::from_secs(60),
            )
            .unwrap();
        assert_eq!(best(target), physical);
        routes
            .remember(
                "forced.test",
                &[target.into()],
                RoutingDecision::Tunnel,
                Duration::ZERO,
            )
            .unwrap();
        assert_eq!(best(target), physical);
        routes
            .remember(
                "forced.test",
                &[target.into()],
                RoutingDecision::Tunnel,
                Duration::from_secs(60),
            )
            .unwrap();
        assert_eq!(best(target), index);
        routes.pin(target.into()).unwrap();
        assert_eq!(best(target), physical);
        let neighbor = Ipv4Addr::new(198, 51, 100, 41);
        assert_eq!(best(neighbor), index);
        drop(routes);
        assert_ne!(best(neighbor), index);
    }
}
