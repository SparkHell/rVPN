// Copyright (C) 2024-2025 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// DNS-over-WebSocket proxy for desktop SOCKS5 mode
//
// Listens on UDP, forwards DNS queries through the server's encrypted /dns
// WebSocket endpoint. Maintains a persistent connection with auto-reconnect
// and supports concurrent queries via an internal query_id map.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use rvpn_core::crypto::{DoubleRatchet, IdentityKey, Signature, Verifier, VerifyingKey, X3DHPublicBundle};
use rvpn_core::crypto::x3dh::X3DHInitiator;
use rvpn_core::crypto::ratchet::RatchetMessage;
use rvpn_core::protocol::HandshakeMessage;
use rvpn_core::protocol::message::{DnsQuery, DnsResponse};

use crate::dns_cache::DnsResolver;
use crate::split_tunnel::{RoutingDecision, SplitTunnel};
use rvpn_tls::{ResumptionStore, TlsFingerprint};
use crate::websocket::{connect_websocket, split_websocket, Message, WebSocketReader, WebSocketWriter};

/// Payload type bytes for DNS messages — must match server's DnsHandler
const DNS_QUERY_LIMIT: usize = 256;
const BLOCKED_DNS_TTL: u32 = 24 * 60 * 60;
const PAYLOAD_DNS_QUERY: u8 = 0x08;
const PAYLOAD_DNS_RESPONSE: u8 = 0x09;

/// Internal message type: (query, dns_txid_for_reply, client_addr, reply_channel)
type QueryMsg = (DnsQuery, u16, SocketAddr, oneshot::Sender<Option<DnsResponse>>);

struct WsManagerTask(tokio::task::JoinHandle<()>);

impl Drop for WsManagerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn receive_datagram(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    loop {
        match socket.recv_from(buf).await {
            // Windows reports ICMP errors from earlier UDP replies on recv_from.
            // A client that closed its socket must not stop the DNS listener.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                debug!("DNS proxy: ignoring UDP peer error: {error}");
            }
            result => return result,
        }
    }
}

/// DNS-over-WebSocket proxy
///
/// Listens for UDP DNS queries on a local port and resolves them through
/// the VPN server's encrypted WebSocket `/dns` endpoint.
///
/// When split tunnel is enabled, bypass/block domains are handled locally
/// without touching the tunnel.
pub struct DnsProxy {
    custom_hosts: Arc<crate::config::HostRecords>,
    listen_addr: SocketAddr,
    server_host: String,
    server_port: u16,
    /// Full path to the DNS endpoint, e.g. "/api/v1/ws/dns"
    server_dns_path: String,
    tls_fingerprint: TlsFingerprint,
    identity_key: Arc<IdentityKey>,
    server_bundle: Arc<X3DHPublicBundle>,
    split_tunnel: Arc<SplitTunnel>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    tun_routes: std::sync::RwLock<Option<std::sync::Weak<crate::tun_routes::Routes>>>,
    next_id: AtomicU64,
    /// DNS resolver with caching for both local and tunnel responses
    dns_resolver: Arc<DnsResolver>,
    /// Explicit UDP/DoH upstreams for local queries (avoids loopback)
    nameservers: rvpn_split_tunnel::dns_cache::DnsUpstreams,
    /// Hostnames of all configured VPN servers (primary + extras), lowercased
    /// with any trailing dot stripped. Queries for these are always resolved
    /// locally — see the dispatch loop for why.
    server_hosts: Arc<Vec<String>>,
    /// DoH endpoints whose system DNS lookups may come back to this proxy.
    doh_hosts: Arc<Vec<String>>,
    /// TLS session resumption store for this proxy's server. Held for the
    /// proxy's lifetime so each WebSocket reconnect (`run_ws_manager` backoff
    /// loop) resumes the cached TLS 1.3 ticket instead of a full handshake.
    resumption: ResumptionStore,
}

impl DnsProxy {
    /// Create a new DNS proxy.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        listen_addr: SocketAddr,
        server_host: String,
        server_port: u16,
        server_path: &str,
        tls_fingerprint: TlsFingerprint,
        identity_key: Arc<IdentityKey>,
        server_bundle: Arc<X3DHPublicBundle>,
        split_tunnel: Arc<SplitTunnel>,
        dns_resolver: Arc<DnsResolver>,
        nameservers: rvpn_split_tunnel::dns_cache::DnsUpstreams,
        extra_server_hosts: Vec<String>,
        doh_hosts: Vec<String>,
        custom_hosts: crate::config::HostRecords,
    ) -> Self {
        // Derive DNS path from base WebSocket path, stripping any mux/tun suffix
        let base_path = server_path.trim_end_matches('/');
        let base_path = base_path
            .strip_suffix("/mux")
            .or_else(|| base_path.strip_suffix("/tun"))
            .unwrap_or(base_path);
        let server_dns_path = format!("{}/dns", base_path);
        // Normalized hostnames of every VPN server this client may connect to.
        let mut server_hosts: Vec<String> =
            Vec::with_capacity(1 + extra_server_hosts.len());
        server_hosts.push(server_host.trim_end_matches('.').to_ascii_lowercase());
        server_hosts.extend(
            extra_server_hosts
                .iter()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase()),
        );
        Self {
            listen_addr,
            server_host,
            server_port,
            server_dns_path,
            tls_fingerprint,
            identity_key,
            server_bundle,
            split_tunnel,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            tun_routes: std::sync::RwLock::new(None),
            next_id: AtomicU64::new(1),
            dns_resolver,
            nameservers,
            server_hosts: Arc::new(server_hosts),
            doh_hosts: Arc::new(doh_hosts),
            custom_hosts: Arc::new(custom_hosts),
            resumption: ResumptionStore::new(),
        }
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub fn prepare_for_tun(&self) {
        *self.tun_routes.write().unwrap_or_else(|e| e.into_inner()) = Some(std::sync::Weak::new());
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub fn set_tun_routes(&self, routes: &Arc<crate::tun_routes::Routes>) {
        *self.tun_routes.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(routes));
    }

    fn tunnel_ipv6_enabled(&self) -> bool {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            self.tun_routes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
                .is_some_and(|routes| routes.ipv6_enabled())
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            false
        }
    }

    /// Start the DNS proxy (runs indefinitely, returns only on fatal error)
    #[allow(dead_code)] // Standalone entry point; the supervisor supplies a bound socket.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let socket = UdpSocket::bind(self.listen_addr)
                .await
                .with_context(|| format!("Failed to bind DNS proxy to {}", self.listen_addr))?;
        self.run_with_socket(socket).await
    }

    pub(crate) async fn run_with_socket(self: Arc<Self>, socket: UdpSocket) -> Result<()> {
        self.run_with_sockets(socket, None).await
    }

    pub(crate) async fn run_with_sockets(
        self: Arc<Self>,
        socket: UdpSocket,
        secondary: Option<UdpSocket>,
    ) -> Result<()> {
        // Channel: UDP tasks → WebSocket connection manager
        let (query_tx, query_rx) = mpsc::channel::<QueryMsg>(DNS_QUERY_LIMIT);
        crate::dashboard::track_dns_queue(query_tx.downgrade());
        let workers = Arc::new(tokio::sync::Semaphore::new(DNS_QUERY_LIMIT));

        // WebSocket connection manager (runs in background, reconnects on failure)
        let self_clone = Arc::clone(&self);
        let _ws_manager = WsManagerTask(tokio::spawn(async move {
            self_clone.run_ws_manager(query_rx).await;
        }));

        let primary = self.serve_socket(socket, &query_tx, &workers);
        if let Some(secondary) = secondary {
            tokio::try_join!(primary, self.serve_socket(secondary, &query_tx, &workers))?;
            Ok(())
        } else {
            primary.await
        }
    }

    async fn serve_socket(
        self: &Arc<Self>,
        socket: UdpSocket,
        query_tx: &mpsc::Sender<QueryMsg>,
        workers: &Arc<tokio::sync::Semaphore>,
    ) -> Result<()> {
        let listener = socket.local_addr()?;
        let socket = Arc::new(socket);
        info!("DNS proxy listening on {listener}");
        // Receive complete EDNS datagrams to avoid WSAEMSGSIZE on Windows.
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, src) = receive_datagram(&socket, &mut buf).await?;
            if n == 0 { continue; }
            let Ok(permit) = workers.clone().try_acquire_owned() else {
                crate::dashboard::DNS_OVERLOAD.fetch_add(1, Ordering::Relaxed);
                if n >= 12 {
                    let reply = build_dns_servfail(&buf[..n], u16::from_be_bytes([buf[0], buf[1]]));
                    let _ = socket.send_to(&reply, src).await;
                }
                continue;
            };
            let data = buf[..n].to_vec();
            let socket_clone = Arc::clone(&socket);
            let query_tx_clone = query_tx.clone();
            let qid = self.next_id.fetch_add(1, Ordering::Relaxed);

            let split_tunnel_clone = Arc::clone(&self.split_tunnel);
            let dns_resolver_clone = Arc::clone(&self.dns_resolver);
            let nameservers_clone = self.nameservers.clone();
            let server_hosts_clone = Arc::clone(&self.server_hosts);
            let custom_hosts = Arc::clone(&self.custom_hosts);
            let doh_hosts = Arc::clone(&self.doh_hosts);
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            let tun_owner = Arc::clone(self);
            tokio::spawn(async move {
                let _permit = permit;
                let process = async {
                    match parse_dns_query(&data) {
                        Ok((dns_txid, domain, qtype)) => {
                            let query_start = Instant::now();
                            debug!("DNS query from {}: {} (type={})", src, domain, qtype);

                            // The VPN server hostnames themselves must never be
                            // resolved through the tunnel: the tunnel needs DNS to
                            // (re)connect, so tunneling these queries creates a
                            // circular dependency — after any disconnect, buffered
                            // queries wait for the tunnel while the tunnel waits
                            // for DNS, and the client never recovers. Resolve them
                            // locally via the same path as bypass domains.
                            let host = domain.trim_end_matches('.');
                            let is_doh_host = doh_hosts.iter().any(|name| name.eq_ignore_ascii_case(host));
                            let is_server_host = server_hosts_clone.iter().any(|name| name.eq_ignore_ascii_case(host));
                            let (decision, gfwlist) = if is_doh_host || is_server_host {
                                (RoutingDecision::Bypass, false)
                            } else {
                                split_tunnel_clone.decide_dns(&domain).await
                            };

                            let mut cache_hit = false;
                            let wire = 'answer: {
                                if decision != RoutingDecision::Block && matches!(qtype, 1 | 28)
                                    && dns_question(&data).is_some_and(|q| q.ends_with(&[0, 1])) {
                                    if let Some(addresses) = matching_host_records(&custom_hosts, host) {
                                        break 'answer match addresses[usize::from(qtype == 28)] {
                                            Some(ip) => custom_address_answer(&data, dns_txid, ip),
                                            None => build_dns_error(&data, dns_txid, 0),
                                        };
                                    }
                                }
                                match decision {
                                RoutingDecision::Bypass => {
                                    // Resolve locally — bypass domain should not go through tunnel
                                    debug!("DNS proxy: resolving {} locally (bypass)", domain);
                                    let result = if is_doh_host {
                                        nameservers_clone.query_bootstrap(&data, listener).await
                                    } else {
                                        resolve_locally(&data, &nameservers_clone).await
                                    };
                                    let wire = match result {
                                        Ok(wire) => {
                                            // Parse and cache successful bypass responses
                                            if let Ok((ips, ttl_secs)) = crate::dns_cache::parse_dns_a_response(&wire, dns_txid) {
                                                let ttl = std::time::Duration::from_secs(ttl_secs as u64);
                                                dns_resolver_clone.store_with_ttl(&domain, ips, ttl).await;
                                            }
                                            wire
                                        }
                                        Err(e) => {
                                            warn!("DNS proxy: local resolution failed for {}: {}", domain, e);
                                            build_dns_servfail(&data, dns_txid)
                                        }
                                    };
                                    wire
                                }
                                RoutingDecision::Block => {
                                    // Return NXDOMAIN — treat blocked ad/tracker as non-existent
                                    debug!("DNS proxy: blocking {} (ad/tracker)", domain);
                                    build_dns_nxdomain(&data, dns_txid)
                                }
                                RoutingDecision::Tunnel => {
                                    // Non-address record types (NS/TXT/MX/HTTPS/...)
                                    // cannot be represented by the tunnel DNS protocol
                                    // (server answers via getaddrinfo — A/AAAA only).
                                    // Resolve them locally with a raw UDP forward so
                                    // diagnostic tools (dig) and HTTPS-RR clients get
                                    // real answers instead of empty NODATA/SERVFAIL.
                                    // A/AAAA — the record types CN resolvers poison
                                    // for connectivity — still go through the tunnel.
                                    if qtype != 1 && qtype != 28 {
                                        debug!("DNS proxy: resolving {} (type={}) locally (non-A/AAAA)", domain, qtype);
                                        let wire = match resolve_locally(
                                            &data, &nameservers_clone
                                        ).await {
                                            Ok(wire) => wire,
                                            Err(e) => {
                                                warn!("DNS proxy: local resolution failed for {} (type={}): {}", domain, qtype, e);
                                                build_dns_servfail(&data, dns_txid)
                                            }
                                        };
                                        wire
                                    } else {

                                    let allow_aaaa = tun_owner.tunnel_ipv6_enabled();

                                    // When the tunnel does not carry IPv6 (e.g. IPv4-only server),
                                    // answer AAAA locally with an empty NOERROR (NODATA) instead of
                                    // spending a tunnel round-trip or letting apps attempt unreachable IPv6.
                                    if qtype == 28 && !allow_aaaa {
                                        let response = DnsResponse {
                                            query_id: 0,
                                            success: true,
                                            ipv4_addrs: vec![],
                                            ipv6_addrs: vec![],
                                            ttl: 300,
                                            error: None,
                                        };
                                        let wire = build_dns_response(&data, dns_txid, &response, false);
                                        break 'answer wire;
                                    }

                                    // Check local cache before forwarding through tunnel.
                                    // A/AAAA queries only: cached address data must never answer a
                                    // non-address question (HTTPS/TXT/etc.).
                                    if qtype == 1 || (qtype == 28 && allow_aaaa) {
                                        if let Some(ips) = dns_resolver_clone.lookup_cached(&domain).await {
                                            let ipv4_addrs: Vec<std::net::Ipv4Addr> = if qtype == 1 {
                                                ips.iter()
                                                    .filter_map(|ip| match ip {
                                                        IpAddr::V4(v4) => Some(*v4),
                                                        _ => None,
                                                    })
                                                    .collect()
                                            } else {
                                                vec![]
                                            };
                                            let ipv6_addrs: Vec<std::net::Ipv6Addr> = if qtype == 28 {
                                                ips.iter()
                                                    .filter_map(|ip| match ip {
                                                        IpAddr::V6(v6) => Some(*v6),
                                                        _ => None,
                                                    })
                                                    .collect()
                                            } else {
                                                vec![]
                                            };
                                            if !ipv4_addrs.is_empty() || !ipv6_addrs.is_empty() {
                                                debug!("DNS proxy: cache hit for {} (qtype={}), skipping tunnel", domain, qtype);
                                                let ttl = dns_resolver_clone.get_remaining_ttl(&domain).await.unwrap_or(14400);
                                                let response = DnsResponse {
                                                    query_id: 0,
                                                    success: true,
                                                    ipv4_addrs,
                                                    ipv6_addrs,
                                                    ttl,
                                                    error: None,
                                                };
                                                let wire = build_dns_response(&data, dns_txid, &response, allow_aaaa);
                                                cache_hit = true;
                                                break 'answer wire;
                                            }
                                        }
                                    }

                                    // Forward through encrypted WebSocket tunnel
                                    let query = DnsQuery {
                                        query_id: qid,
                                        domain: domain.clone(),
                                        query_type: qtype,
                                    };
                                    let (reply_tx, reply_rx) = oneshot::channel();
                                    if query_tx_clone.try_send((query, dns_txid, src, reply_tx)).is_err() {
                                        crate::dashboard::DNS_OVERLOAD.fetch_add(1, Ordering::Relaxed);
                                        break 'answer build_dns_servfail(&data, dns_txid);
                                    }
                                    // 5s timeout — if the WebSocket is zombie (protocol alive but
                                    // server not responding), don't hang the DNS client forever.
                                    let wire = match tokio::time::timeout(tokio::time::Duration::from_secs(5), reply_rx).await {
                                        // Propagate resolution failure as SERVFAIL
                                        // instead of a NOERROR with no answers —
                                        // NODATA wrongly tells stubs the name
                                        // exists but has no such record.
                                        Ok(Ok(Some(r))) if r.success => build_dns_response(&data, dns_txid, &r, allow_aaaa),
                                        _ => build_dns_servfail(&data, dns_txid),
                                    };
                                    wire
                                    }
                                }
                            }};
                            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                            let tun_routes = tun_owner.tun_routes.read().unwrap_or_else(|e| e.into_inner()).clone();
                            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                            let wire = if let Some(weak) = tun_routes {
                                let endpoint = is_doh_host || is_server_host;
                                if let Some(routes) = weak.upgrade() {
                                    match prepare_tun_answer(&routes, &split_tunnel_clone, &data, &wire,
                                        &domain, dns_txid, qtype, endpoint).await {
                                        Ok(Some(answer)) => answer,
                                        Ok(None) => wire,
                                        Err(error) => {
                                            warn!(%error, "Failed to prepare TUN DNS routes");
                                            build_dns_servfail(&data, dns_txid)
                                        }
                                    }
                                } else if !endpoint && decision != RoutingDecision::Block {
                                    build_dns_servfail(&data, dns_txid)
                                } else {
                                    wire
                                }
                            } else {
                                wire
                            };
                            use crate::dashboard::DnsDecision;
                            let route = match decision {
                                RoutingDecision::Block => DnsDecision::Block,
                                RoutingDecision::Tunnel if qtype == 1 => DnsDecision::Tunnel,
                                _ => DnsDecision::Bypass,
                            };
                            crate::dashboard::record_dns_answer(&domain, qtype, route, cache_hit, gfwlist,
                                decision == RoutingDecision::Bypass, query_start.elapsed(), &wire);
                            if let Err(e) = socket_clone.send_to(&wire, src).await {
                                debug!("DNS proxy: failed to send response to {}: {}", src, e);
                            }
                        }
                        Err(e) => {
                            warn!("DNS proxy: failed to parse query from {}: {}", src, e);
                        }
                    }
                };
                if tokio::time::timeout(std::time::Duration::from_secs(10), process).await.is_err() && data.len() >= 12 {
                    let _ = socket_clone.send_to(&build_dns_servfail(&data, u16::from_be_bytes([data[0],data[1]])), src).await;
                }
            });
        }
    }

    /// Connection manager loop — reconnects on failure with exponential backoff
    async fn run_ws_manager(self: Arc<Self>, mut query_rx: mpsc::Receiver<QueryMsg>) {
        let mut backoff_secs: u64 = 2;

        loop {
            match self.run_ws_session(&mut query_rx).await {
                Ok(_) => {
                    info!(
                        "DNS proxy: WebSocket closed, reconnecting in {}s...",
                        backoff_secs
                    );
                    backoff_secs = 2; // reset on clean close
                }
                Err(e) => {
                    warn!(
                        "DNS proxy: WebSocket error: {:#}, reconnecting in {}s...",
                        e, backoff_secs
                    );
                }
            }
            tokio::time::sleep(tokio::time::Duration::from_secs(backoff_secs)).await;
            backoff_secs = (backoff_secs * 2).min(10);
        }
    }

    /// Single WebSocket session: connect, handshake, process queries until closed
    async fn run_ws_session(
        &self,
        query_rx: &mut mpsc::Receiver<QueryMsg>,
    ) -> Result<()> {
        let ws = connect_websocket(
            &self.server_host,
            self.server_port,
            &self.server_dns_path,
            self.tls_fingerprint,
            None,
            Some(&self.resumption),
        )
        .await
        .context("DNS proxy: WebSocket connect failed")?;

        // Split into reader/writer. The task handle is bound for the lifetime
        // of this tunnel run; its Drop signals the reader/writer/ping helper
        // tasks to stop when the run ends (reconnect or shutdown).
        let (mut reader, writer, _ws_tasks) = split_websocket(ws);

        let mut ratchet = crate::websocket::connect_stage(
            "x3dh_handshake",
            Duration::from_secs(15),
            dns_handshake(
                &mut reader,
                &writer,
                &self.identity_key,
                &self.server_bundle,
            ),
        )
        .await
        .context("DNS proxy: X3DH handshake failed")?;

        info!(
            "DNS proxy: connected to {}{}",
            self.server_host, self.server_dns_path
        );

        // Drain any stale queries that were buffered while disconnected.
        // Their UDP handlers have already timed out (5s), so responses
        // would be ignored anyway. Prevents stale burst on fresh connection.
        let mut drained = 0;
        while let Ok((_, _, _, reply_tx)) = query_rx.try_recv() {
            let _ = reply_tx.send(None);
            drained += 1;
        }
        if drained > 0 {
            warn!("DNS proxy: drained {} stale queries from disconnect buffer", drained);
        }

        /// Pending query with metadata needed for caching and timeout detection
        struct PendingQuery {
            tx: oneshot::Sender<Option<DnsResponse>>,
            domain: String,
            sent_at: Instant,
        }

        // Pending queries: query_id → pending query
        let mut pending: HashMap<u64, PendingQuery> = HashMap::new();

        // Persistent interval for checking pending query age. Using a persistent
        // interval (not tokio::time::sleep inside select!) ensures the check fires
        // regularly even when other branches (reader.recv, query_rx) fire frequently.
        // Tick at half the pending-timeout (10s) so an unanswered query is
        // detected within ~10-15s rather than up to 2x the threshold.
        let mut check_interval = tokio::time::interval(Duration::from_secs(5));
        check_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                // Outgoing: new DNS query from UDP handler
                msg = query_rx.recv(), if pending.len() < DNS_QUERY_LIMIT => {
                    match msg {
                        Some((query, _dns_txid, _src, reply_tx)) => {
                            if reply_tx.is_closed() { continue; }
                            let query_id = query.query_id;

                            let query_bytes = serde_json::to_vec(&query)
                                .context("DNS proxy: failed to serialize DnsQuery")?;

                            let encrypted = ratchet
                                .encrypt(&query_bytes, &[PAYLOAD_DNS_QUERY])
                                .map_err(|e| anyhow::anyhow!("DNS proxy: encrypt failed: {:?}", e))?;

                            let serialized = encrypted
                                .to_bytes()
                                .context("DNS proxy: failed to serialize RatchetMessage")?;

                            writer
                                .send(Message::Binary(serialized))
                                .await
                                .context("DNS proxy: failed to send query")?;

                            pending.insert(query_id, PendingQuery {
                                tx: reply_tx,
                                domain: query.domain,
                                sent_at: Instant::now(),
                            });
                        }
                        None => break, // channel closed (proxy shutting down)
                    }
                }

                // Incoming: response from server (with 120s read timeout as backstop)
                response = tokio::time::timeout(Duration::from_secs(120), reader.recv()) => {
                    match response {
                        Ok(Some(Message::Binary(data))) => {
                            let ratchet_msg = match RatchetMessage::from_bytes(&data) {
                                Ok(m) => m,
                                Err(e) => {
                                    warn!("DNS proxy: failed to parse RatchetMessage: {}", e);
                                    continue;
                                }
                            };

                            let plaintext = match ratchet.decrypt(&ratchet_msg, &[PAYLOAD_DNS_RESPONSE]) {
                                Ok(p) => p,
                                Err(e) => {
                                    warn!("DNS proxy: decryption failed: {:?}", e);
                                    continue;
                                }
                            };

                            let dns_response: DnsResponse = match serde_json::from_slice(&plaintext) {
                                Ok(r) => r,
                                Err(e) => {
                                    warn!("DNS proxy: failed to parse DnsResponse: {}", e);
                                    continue;
                                }
                            };

                            let qid = dns_response.query_id;
                            if let Some(pq) = pending.remove(&qid) {
                                // Cache successful responses (both IPv4 and IPv6) to avoid redundant tunnel round-trips
                                if dns_response.success {
                                    let mut ips: Vec<IpAddr> = Vec::with_capacity(
                                        dns_response.ipv4_addrs.len() + dns_response.ipv6_addrs.len(),
                                    );
                                    ips.extend(dns_response.ipv4_addrs.iter().map(|ip| IpAddr::V4(*ip)));
                                    ips.extend(dns_response.ipv6_addrs.iter().map(|ip| IpAddr::V6(*ip)));
                                    if !ips.is_empty() {
                                        let ttl = Duration::from_secs(dns_response.ttl as u64);
                                        self.dns_resolver.store_with_ttl(&pq.domain, ips, ttl).await;
                                    }
                                }
                                let _ = pq.tx.send(Some(dns_response));
                            }
                        }
                        Ok(Some(Message::Close(_))) | Ok(None) => {
                            // Fail all pending queries so their UDP handlers can send SERVFAIL
                            for (_, pq) in pending.drain() {
                                let _ = pq.tx.send(None);
                            }
                            break;
                        }
                        Ok(Some(_)) => {
                            // Ping/Pong or other control frames — keepalive received,
                            // but not a DNS response. Continue waiting.
                        }
                        Err(_) => {
                            // No WebSocket activity for 120s. This catches connections
                            // that are completely silent (no pings, no responses).
                            warn!("DNS proxy: no WebSocket activity for 120s, forcing reconnect ({} pending queries)", pending.len());
                            for (_, pq) in pending.drain() {
                                let _ = pq.tx.send(None);
                            }
                            anyhow::bail!("DNS proxy: WebSocket read timeout (120s)");
                        }
                    }
                }

                // Application-level timeout: check if any pending query has been
                // waiting for a response for more than 10s. The server caps
                // resolution at 5s, so a healthy connection always answers well
                // within this window. Using a persistent interval guarantees this
                // check runs regularly regardless of WebSocket control-frame
                // traffic that would reset a naive sleep.
                _ = check_interval.tick(), if !pending.is_empty() => {
                    let now = Instant::now();
                    let oldest = pending.values().map(|pq| pq.sent_at).min();
                    if let Some(oldest) = oldest {
                        if now.duration_since(oldest) >= Duration::from_secs(10) {
                            warn!("DNS proxy: {} pending queries with no response for 10s, forcing reconnect", pending.len());
                            for (_, pq) in pending.drain() {
                                let _ = pq.tx.send(None);
                            }
                            anyhow::bail!("DNS proxy: pending query timeout (10s)");
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

/// Perform X3DH handshake for the DNS WebSocket connection
///
/// Mirrors StreamRelay::perform_handshake but for the DNS endpoint.
async fn dns_handshake(
    reader: &mut WebSocketReader,
    writer: &WebSocketWriter,
    identity_key: &Arc<IdentityKey>,
    server_bundle: &X3DHPublicBundle,
) -> Result<DoubleRatchet> {
    let initiator = X3DHInitiator::from_identity_key(Arc::clone(identity_key));

    let identity_public = initiator.identity_key.x25519_public_key();
    let ephemeral_public = initiator.ephemeral_key.public_key.to_bytes();

    let hello = HandshakeMessage::Hello {
        version: rvpn_core::protocol::ProtocolVersion::CURRENT,
        auth_method: rvpn_core::protocol::AuthMethod::X3DH,
        ephemeral_key: Some(ephemeral_public.to_vec()),
        identity_key: Some(identity_public.to_vec()),
        session_token: None,
        connection_nonce: None,
    };

    let hello_bytes = serde_json::to_vec(&hello).context("Failed to serialize Hello")?;
    writer
        .send(Message::Binary(hello_bytes))
        .await
        .context("Failed to send Hello")?;

    // Bound the wait for ServerHello so a server that accepts the WebSocket
    // but never completes the handshake cannot stall the reconnect loop.
    let response = tokio::time::timeout(Duration::from_secs(15), reader.recv())
        .await
        .map_err(|_| anyhow::anyhow!("DNS handshake: timed out waiting for ServerHello (15s)"))?
        .ok_or_else(|| anyhow::anyhow!("DNS WebSocket closed during handshake"))?;

    match response {
        Message::Binary(data) => {
            let server_hello: HandshakeMessage =
                serde_json::from_slice(&data).context("Failed to parse ServerHello")?;

            match server_hello {
                HandshakeMessage::ServerHello {
                    ephemeral_key: server_ephemeral_key,
                    identity_key: server_identity_key,
                    signed_prekey: server_signed_prekey,
                    prekey_signature: server_prekey_signature,
                } => {
                    let server_ephemeral: [u8; 32] = server_ephemeral_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("Server ephemeral key has invalid length"))?;
                    let server_identity_key: [u8; 32] = server_identity_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("Server identity key has invalid length"))?;
                    let server_signed_prekey: [u8; 32] = server_signed_prekey
                        .as_slice()
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("Server signed prekey has invalid length"))?;
                    let prekey_signature_bytes: [u8; 64] = server_prekey_signature
                        .as_slice()
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("Prekey signature has invalid length"))?;

                    // Enforce server identity key pin match against configured bundle
                    if !rvpn_core::crypto::constant_time_eq(
                        &server_identity_key,
                        &server_bundle.identity_key,
                    ) {
                        anyhow::bail!(
                            "DNS handshake: server identity key mismatch against configured prekey bundle"
                        );
                    }

                    // Verify the Ed25519 signature on signed_prekey using the server's wire identity_key.
                    let verifying_key = VerifyingKey::from_bytes(&server_identity_key)
                        .map_err(|e| anyhow::anyhow!("Invalid server identity key: {}", e))?;
                    let signature = Signature::from_bytes(&prekey_signature_bytes);
                    verifying_key
                        .verify(&server_signed_prekey, &signature)
                        .map_err(|e| anyhow::anyhow!("Invalid prekey signature: {}", e))?;

                    let received_bundle = X3DHPublicBundle {
                        identity_key: server_identity_key,
                        identity_x25519_key: verifying_key.to_montgomery().to_bytes(),
                        signed_prekey: server_signed_prekey,
                        prekey_signature: prekey_signature_bytes,
                        one_time_prekey: None,
                        identity_key_version: server_bundle.identity_key_version,
                        rotation_signature: server_bundle.rotation_signature,
                    };

                    let (shared_secret, _) = initiator
                        .agree(&received_bundle)
                        .context("X3DH key agreement failed")?;

                    let session_secret = rvpn_core::crypto::x3dh::mix_server_ephemeral(
                        &shared_secret,
                        &initiator.ephemeral_key.private_key.to_bytes(),
                        &server_ephemeral,
                    )
                    .context("DNS handshake: ephemeral forward-secrecy mix failed")?;

                    Ok(DoubleRatchet::init_alice(session_secret, server_ephemeral))
                }
                _ => Err(anyhow::anyhow!("Unexpected handshake message from server")),
            }
        }
        _ => Err(anyhow::anyhow!("Expected binary message during handshake")),
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[allow(clippy::too_many_arguments)]
async fn prepare_tun_answer(
    routes: &crate::tun_routes::Routes,
    split: &SplitTunnel,
    query: &[u8],
    wire: &[u8],
    domain: &str,
    txid: u16,
    qtype: u16,
    endpoint: bool,
) -> Result<Option<Vec<u8>>> {
    use hickory_proto::{op::Message, rr::RData};
    if qtype != 1 && qtype != 28 {
        return Ok(None);
    }
    let answer = match Message::from_vec(wire) {
        Ok(answer) if answer.metadata.id == txid => answer,
        _ => return Ok(None),
    };
    let requested = Message::from_vec(query)?;
    anyhow::ensure!(answer.queries == requested.queries, "TUN DNS answer does not match its question");
    let ips: Vec<IpAddr> = answer.answers.iter().filter_map(|record| match &record.data {
        RData::A(ip) => Some(IpAddr::V4(ip.0)),
        RData::AAAA(ip) => Some(IpAddr::V6(ip.0)),
        _ => None,
    }).collect();
    if ips.is_empty() { return Ok(None); }
    if endpoint {
        for address in ips { routes.pin(address)?; }
        return Ok(None);
    }
    let decision = split.decide(domain, &ips).await;
    if qtype == 28 && decision != RoutingDecision::Bypass && !routes.ipv6_enabled() {
        return Ok(Some(build_dns_error(query, txid, 0)));
    }
    let ttl = answer.answers.iter().map(|record| record.ttl).min().unwrap_or_default().max(1);
    routes.remember(domain, &ips, decision, Duration::from_secs(ttl.into()))?;
    Ok(None)
}

/// Parse a DNS wire-format query packet.
///
/// Returns `(transaction_id, domain, qtype)`.
fn parse_dns_query(data: &[u8]) -> Result<(u16, String, u16)> {
    if data.len() < 17 {
        return Err(anyhow::anyhow!("DNS query too short ({} bytes)", data.len()));
    }

    anyhow::ensure!(dns_question(data).is_some(), "Invalid DNS question");
    let txid = u16::from_be_bytes([data[0], data[1]]);

    // Walk the QNAME labels starting at byte 12
    let mut pos = 12usize;
    let mut labels: Vec<&str> = Vec::new();

    loop {
        if pos >= data.len() {
            return Err(anyhow::anyhow!("Truncated DNS QNAME"));
        }
        let len = data[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            return Err(anyhow::anyhow!(
                "DNS pointer compression unsupported in client queries"
            ));
        }
        pos += 1;
        if pos + len > data.len() {
            return Err(anyhow::anyhow!("DNS label extends beyond packet"));
        }
        labels.push(
            std::str::from_utf8(&data[pos..pos + len])
                .map_err(|_| anyhow::anyhow!("Invalid UTF-8 in DNS label"))?,
        );
        pos += len;
    }

    let domain = labels.join(".");

    if pos + 4 > data.len() {
        return Err(anyhow::anyhow!("Truncated DNS QTYPE/QCLASS"));
    }
    let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);

    Ok((txid, domain, qtype))
}

/// Build a DNS wire-format response from a resolved DnsResponse.
///
/// `query` is the original raw wire-format query packet (for extracting the question section).
/// `txid` is the DNS transaction ID (from `parse_dns_query`).
/// `include_ipv6` controls whether AAAA records are emitted (enabled when IPv6 tunneling is active).
fn build_dns_response(query: &[u8], txid: u16, response: &DnsResponse, include_ipv6: bool) -> Vec<u8> {
    let v6_count = if include_ipv6 { response.ipv6_addrs.len() } else { 0 };
    let ancount = (response.ipv4_addrs.len() + v6_count) as u16;
    let mut out = Vec::with_capacity(64 + 16 * response.ipv4_addrs.len() + 28 * v6_count);

    // Header
    out.extend_from_slice(&txid.to_be_bytes());
    // Flags: QR=1 (response), RD=1 (recursion desired, mirrored), RA=1 (available)
    out.extend_from_slice(&[0x81, 0x80]);
    out.extend_from_slice(&[0x00, 0x01]);           // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes());  // ANCOUNT
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NSCOUNT=0, ARCOUNT=0

    // Question section: properly parse QNAME length and copy only the question bytes
    // (not the OPT record that may be present in the original query)
    if let Some(question) = dns_question(query) {
        out.extend_from_slice(question);
    }

    // Answer records — pointer 0xC00C refers to QNAME at offset 12
    let ttl = response.ttl.max(30).to_be_bytes();

    for addr in &response.ipv4_addrs {
        out.extend_from_slice(&[0xC0, 0x0C]); // name pointer → offset 12
        out.extend_from_slice(&[0x00, 0x01]); // Type A
        out.extend_from_slice(&[0x00, 0x01]); // Class IN
        out.extend_from_slice(&ttl);
        out.extend_from_slice(&[0x00, 0x04]); // RDLENGTH = 4
        out.extend_from_slice(&addr.octets());
    }

    if include_ipv6 {
        for addr in &response.ipv6_addrs {
            out.extend_from_slice(&[0xC0, 0x0C]); // name pointer → offset 12
            out.extend_from_slice(&[0x00, 0x1C]); // Type AAAA (28)
            out.extend_from_slice(&[0x00, 0x01]); // Class IN
            out.extend_from_slice(&ttl);
            out.extend_from_slice(&[0x00, 0x10]); // RDLENGTH = 16
            out.extend_from_slice(&addr.octets());
        }
    }

    out
}

/// Return the complete, uncompressed question without any trailing EDNS data.
fn dns_question(query: &[u8]) -> Option<&[u8]> {
    if query.get(4..6)? != [0, 1] {
        return None;
    }
    let mut pos = 12;
    loop {
        let len = *query.get(pos)? as usize;
        if len == 0 {
            return query.get(12..pos + 5);
        }
        if len > 63 {
            return None;
        }
        pos += 1 + len;
    }
}

/// Forward local/bypass queries using the explicit UDP/DoH upstream list.
async fn resolve_locally(
    query: &[u8],
    nameservers: &rvpn_split_tunnel::dns_cache::DnsUpstreams,
) -> Result<Vec<u8>> {
    nameservers.query(query).await
}

fn build_dns_nxdomain(query: &[u8], txid: u16) -> Vec<u8> {
    let mut wire = build_dns_error(query, txid, 3);
    if !dns_question(query).is_some_and(|question| question.ends_with(&[0, 1])) {
        return wire;
    }

    // Scope the synthetic SOA to the queried name. Its TTL and minimum
    // both carry the negative-cache lifetime.
    wire[9] = 1;
    wire.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1]); // Query name, SOA, IN
    wire.extend_from_slice(&BLOCKED_DNS_TTL.to_be_bytes());
    wire.extend_from_slice(&22u16.to_be_bytes());
    wire.extend_from_slice(&[0, 0]); // Root names for MNAME and RNAME
    for field in [0u32, 0, 0, 0, BLOCKED_DNS_TTL] {
        wire.extend_from_slice(&field.to_be_bytes());
    }
    wire
}

fn build_dns_servfail(query: &[u8], txid: u16) -> Vec<u8> {
    build_dns_error(query, txid, 2)
}

fn matching_host_records<'a>(
    records: &'a crate::config::HostRecords,
    host: &str,
) -> Option<&'a [Option<IpAddr>; 2]> {
    if records.is_empty() { return None; }
    let host = host.to_ascii_lowercase();
    if let Some(addresses) = records.get(&host) { return Some(addresses); }
    // Check suffixes on label boundaries, longest first. Skip the apex itself.
    for (dot, _) in host.match_indices('.') {
        let pattern = format!("*{}", &host[dot..]);
        if let Some(addresses) = records.get(&pattern) { return Some(addresses); }
    }
    None
}

fn custom_address_answer(query: &[u8], txid: u16, ip: IpAddr) -> Vec<u8> {
    let mut wire = build_dns_error(query, txid, 0);
    wire[7] = 1;
    let (kind, bytes) = match ip {
        IpAddr::V4(addr) => (1u8, addr.octets().to_vec()),
        IpAddr::V6(addr) => (28, addr.octets().to_vec()),
    };
    wire.extend_from_slice(&[0xc0, 12, 0, kind, 0, 1]);
    wire.extend_from_slice(&30u32.to_be_bytes());
    wire.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    wire.extend_from_slice(&bytes);
    wire
}

fn build_dns_error(query: &[u8], txid: u16, rcode: u8) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    out[2] = 0x80 | (query.get(2).copied().unwrap_or_default() & 0x79);
    out[3] = 0x80 | rcode;
    if let Some(question) = dns_question(query) {
        out[5] = 1;
        out.extend_from_slice(question);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn takeover_defaults_off_and_rejects_both_loopback_upstreams() {
        let mut config: crate::config::DnsProxyConfig = toml::from_str(
            "enabled = true\nlisten_address = '127.0.0.1:1053'"
        ).unwrap();
        assert!(!config.takes_over_system_dns());
        assert_eq!(config.effective_listener(), "127.0.0.1:1053");
        config.takeover_system_dns = true;
        assert_eq!(config.effective_listener(), "127.0.0.1:53");
        config.validate_system_dns(&Default::default()).unwrap();
        for upstream in ["127.0.0.1", "[::1]:53"] {
            config.nameservers = vec![upstream.into()];
            assert!(config.validate_system_dns(&Default::default()).is_err());
        }
        config.enabled = false;
        assert!(!config.takes_over_system_dns());
        assert_eq!(config.effective_listener(), "127.0.0.1:1053");
    }

    #[tokio::test]
    async fn dual_stack_listeners_handle_dns_and_reply_to_the_correct_client() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
        use hickory_proto::rr::{Name, RecordType};
        use rvpn_core::crypto::x3dh::X3DHResponder;

        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v6 = UdpSocket::bind("[::1]:0").await.unwrap();
        tokio::try_join!(
            crate::runtime_control::check_dns_loopback(&v4),
            crate::runtime_control::check_dns_loopback(&v6)
        )
        .unwrap();
        let addresses = [v4.local_addr().unwrap(), v6.local_addr().unwrap()];
        let resolver = Arc::new(DnsResolver::new(true, 300, 100, false, true, vec![]));
        let ad_list = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ad_list.path(), "blocked.test\n").unwrap();
        let rules = crate::split_tunnel::SplitTunnelConfig {
            enabled: true,
            block_ads: true,
            ad_block_file: Some(ad_list.path().into()),
            tunnel_domains: vec!["routing.test".into()],
            ..Default::default()
        };
        let split = Arc::new(SplitTunnel::new(rules, resolver.clone()).await.unwrap());
        let proxy = DnsProxy::new(addresses[0], "127.0.0.1".into(), 1, "/ws",
            TlsFingerprint::default(), Arc::new(IdentityKey::generate()),
            Arc::new(X3DHResponder::new().get_public_bundle()), split, resolver,
            rvpn_split_tunnel::dns_cache::DnsUpstreams::new(&["127.0.0.1:1".into()]).unwrap(),
            vec![], vec![], crate::config::DnsProxyConfig {
                custom_hosts: vec!["Internal.EXAMPLE.TEST. 192.0.2.5".into(), "internal.example.test 2001:db8::5".into(),
                    "*.EXAMPLE.TEST 192.0.2.6".into(), "*.abc.example.test. 2001:db8::7".into()],
                ..Default::default()
            }.host_records().unwrap());
        let service = tokio::spawn(Arc::new(proxy).run_with_sockets(v4, Some(v6)));
        for address in addresses {
            let client = UdpSocket::bind(SocketAddr::new(address.ip(), 0)).await.unwrap();
            client.connect(address).await.unwrap();
            for (host, kind, expected) in [
                ("internal.example.test", RecordType::A, "192.0.2.5"),
                ("internal.example.test", RecordType::AAAA, "2001:db8::5"),
                ("abc.example.test", RecordType::A, "192.0.2.6"),
                ("api.abc.example.test", RecordType::AAAA, "2001:db8::7"),
                ("v1.API.abc.example.test", RecordType::AAAA, "2001:db8::7"),
            ] {
                let mut query = Message::new(42, MessageType::Query, OpCode::Query);
                query.add_query(Query::query(Name::from_ascii(host).unwrap(), kind));
                client.send(&query.to_vec().unwrap()).await.unwrap();
                let mut buf = [0; 512];
                let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf)).await.unwrap().unwrap();
                let answer = Message::from_vec(&buf[..n]).unwrap();
                assert_eq!(answer.answers[0].data.to_string(), expected);
            }
            for kind in [RecordType::A, RecordType::AAAA] {
                let mut query = Message::new(43, MessageType::Query, OpCode::Query);
                let name = Name::from_ascii("blocked.test.").unwrap();
                query.add_query(Query::query(name.clone(), kind));
                client.send(&query.to_vec().unwrap()).await.unwrap();

                let mut buf = [0; 512];
                let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                let answer = Message::from_vec(&buf[..n]).unwrap();
                assert_eq!(answer.metadata.id, 43);
                assert_eq!(answer.metadata.response_code, ResponseCode::NXDomain);
                assert_eq!(answer.queries, query.queries);
                assert!(answer.answers.is_empty());
                let [authority] = answer.authorities.as_slice() else {
                    panic!("blocked response must include one authority record");
                };
                assert_eq!(authority.name, name);
                assert_eq!(authority.ttl, 86_400);
                let hickory_proto::rr::RData::SOA(soa) = &authority.data else {
                    panic!("blocked response authority must be an SOA record");
                };
                assert_eq!(soa.minimum, 86_400);
            }
            // Tunnel AAAA produces NODATA locally and requires no external resolver.
            let mut query = Message::new(123, MessageType::Query, OpCode::Query);
            query.add_query(Query::query(Name::from_ascii("routing.test.").unwrap(), RecordType::AAAA));
            client.send(&query.to_vec().unwrap()).await.unwrap();
            let mut buf = [0; 512];
            let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf)).await.unwrap().unwrap();
            let answer = Message::from_vec(&buf[..n]).unwrap();
            assert_eq!(answer.metadata.id, 123);
            assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
            assert_eq!(answer.queries, query.queries);
        }
        service.abort();
    }

    #[test]
    fn dns_errors_echo_the_question_without_edns() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
        use hickory_proto::rr::{Name, RecordType};

        let mut query = Message::new(42, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(Name::from_ascii("example.com.").unwrap(), RecordType::A));
        let mut wire = query.to_vec().unwrap();
        wire.extend_from_slice(&[0; 11]);
        for (response, code) in [
            (build_dns_nxdomain(&wire, 42), ResponseCode::NXDomain),
            (build_dns_servfail(&wire, 42), ResponseCode::ServFail),
        ] {
            let parsed = Message::from_vec(&response).unwrap();
            assert_eq!(parsed.metadata.id, 42);
            assert_eq!(parsed.metadata.response_code, code);
            assert!(!parsed.metadata.recursion_desired);
            assert_eq!(parsed.queries, query.queries);
            assert_eq!(parsed.authorities.len(), usize::from(code == ResponseCode::NXDomain));
            assert!(parsed.edns.is_none());
        }
        assert_eq!(build_dns_nxdomain(&wire[..13], 42).len(), 12);
        assert_eq!(build_dns_servfail(&wire[..13], 42).len(), 12);
    }

    #[test]
    fn build_dns_response_emits_aaaa_only_when_ipv6_enabled() {
        use hickory_proto::{
            op::{Message, Query},
            rr::{Name, RData, RecordType},
        };
        let mut query = Message::query();
        query.metadata.id = 77;
        query.add_query(Query::query(Name::from_ascii("ipv6.example.test.").unwrap(), RecordType::AAAA));
        let wire = query.to_vec().unwrap();
        let v6: std::net::Ipv6Addr = "2001:db8::42".parse().unwrap();
        let resp = DnsResponse {
            query_id: 1,
            success: true,
            ipv4_addrs: vec![],
            ipv6_addrs: vec![v6],
            ttl: 120,
            error: None,
        };

        let stripped = Message::from_vec(&build_dns_response(&wire, 77, &resp, false)).unwrap();
        assert!(stripped.answers.is_empty());

        let with_v6 = Message::from_vec(&build_dns_response(&wire, 77, &resp, true)).unwrap();
        assert_eq!(with_v6.answers.len(), 1);
        assert_eq!(with_v6.answers[0].data, RData::AAAA(hickory_proto::rr::rdata::AAAA(v6)));
    }

    #[tokio::test]
    async fn listener_survives_closed_udp_peer_and_receives_large_datagrams() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_address = closed_peer.local_addr().unwrap();
        drop(closed_peer);
        listener
            .send_to(b"late reply", closed_address)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = vec![42u8; 4096];
        client
            .send_to(&payload, listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = vec![0u8; 65535];
        let (length, source) = tokio::time::timeout(
            Duration::from_secs(2),
            receive_datagram(&listener, &mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(source, client.local_addr().unwrap());
        assert_eq!(&buffer[..length], payload.as_slice());
    }

    #[tokio::test]
    async fn listener_task_drop_stops_connection_manager() {
        let (ready_tx, ready_rx) = oneshot::channel();
        let (stopped_tx, stopped_rx) = oneshot::channel::<()>();
        let manager = WsManagerTask(tokio::spawn(async move {
            let _stopped = stopped_tx;
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
        }));
        ready_rx.await.unwrap();
        drop(manager);
        assert!(tokio::time::timeout(Duration::from_secs(2), stopped_rx)
            .await
            .unwrap()
            .is_err());
    }
}
