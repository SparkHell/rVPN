//! Embedded React control panel. The CIDR allowlist and same-origin checks
//! apply to both HTTP and WebSocket requests; configuration never uses CORS.
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use ip_network::IpNetwork;
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_tungstenite::tungstenite::{
    handshake::server::create_response,
    http::Request,
    protocol::{Role, WebSocketConfig},
    Message,
};

use crate::{
    config::ClientConfig,
    dashboard::{now_unix, render_stats_json, DashboardState},
};

const HTML: &[u8] = include_bytes!("../ui-dist/index.html");
const MAX_MESSAGE: usize = 1024 * 1024;

pub struct ControlPanel {
    path: PathBuf,
    setup_listen_override: Option<String>,
    active: std::sync::RwLock<(ClientConfig, String, Option<String>)>,
    writes: Mutex<()>,
    runtime_error: std::sync::Mutex<Option<String>>,
    applier: std::sync::Mutex<Option<tokio::sync::mpsc::Sender<ApplyRequest>>>,
    connections: Arc<tokio::sync::Semaphore>,
    auth_sessions: std::sync::RwLock<std::collections::HashSet<String>>,
}

pub struct ApplyRequest {
    pub config: ClientConfig,
    pub revision: String,
    pub reply: tokio::sync::oneshot::Sender<std::result::Result<(), String>>,
}

pub fn setup_config() -> ClientConfig {
    let mut config = ClientConfig::default();
    config.dashboard.enabled = true;
    config
}

fn revision(bytes: &[u8]) -> String {
    hex::encode(Sha1::digest(bytes))
}

fn preserve_config_metadata(file: &std::fs::File, metadata: &std::fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::{os::fd::AsRawFd, os::unix::fs::MetadataExt};

        // An elevated foreground run (macOS/Linux sudo) must leave the user's config editable
        // after disabling system DNS/TUN and returning to an ordinary launch.
        if unsafe { libc::geteuid() } == 0 {
            let result = unsafe { libc::fchown(file.as_raw_fd(), metadata.uid(), metadata.gid()) };
            if result != 0 {
                return Err(std::io::Error::last_os_error()).context("无法保留配置文件所有者");
            }
        }
    }
    file.set_permissions(metadata.permissions())?;
    Ok(())
}

fn merge_defaults(defaults: &mut Value, input: Value) {
    match (defaults, input) {
        (Value::Object(base), Value::Object(input)) => {
            for (key, value) in input {
                merge_defaults(base.entry(key).or_insert(Value::Null), value);
            }
        }
        (base, input) => *base = input,
    }
}

fn remove_retired_fields(config: &mut Value) {
    if let Some(tun) = config.get_mut("tun").and_then(Value::as_object_mut) {
        tun.remove("ip_address");
    }
    if let Some(network) = config.get_mut("network").and_then(Value::as_object_mut) {
        network.remove("dns_servers");
        network.remove("prefer_ipv4");
    }
}

pub(crate) fn without_nulls(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, without_nulls(v)))
                .collect(),
        ),
        Value::Array(array) => Value::Array(array.into_iter().map(without_nulls).collect()),
        other => other,
    }
}

fn route_target(input: &str) -> Result<url::Host> {
    let input = input.trim().trim_end_matches('.');
    if let Ok(ip) = input.parse::<std::net::IpAddr>() {
        return Ok(match ip {
            std::net::IpAddr::V4(ip) => url::Host::Ipv4(ip),
            std::net::IpAddr::V6(ip) => url::Host::Ipv6(ip),
        });
    }
    let host = url::Host::parse(input).context("请输入域名或 IP 地址")?;
    if let url::Host::Domain(name) = &host {
        anyhow::ensure!(name.len() <= 253 && name.split('.').all(|label|
            !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') &&
            label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        ), "请输入域名或 IP 地址");
    }
    Ok(host)
}

async fn inspect_route(config: ClientConfig, input: &str) -> Result<Value> {
    use rvpn_split_tunnel::{SplitTunnel, RoutingDecision};
    use rvpn_split_tunnel::dns_cache::{DnsResolver, doh_upstream_hostname};
    let target = route_target(input)?;
    anyhow::ensure!(!config.tun.enabled, "此查询适用于 SOCKS5、HTTP 和本地 DNS 代理模式");
    let server_hosts = crate::split_tunnel::server_endpoint_hosts(&config);
    let mut rules = config.split_tunnel;
    rules.auto_reload_interval = 0;
    let resolver = Arc::new(DnsResolver::new(false, config.network.dns_cache_ttl,
        config.network.dns_cache_size, config.network.ipv6_enabled, false, vec![])
        .with_nameservers(&config.dns_proxy.nameservers)?);
    let split = SplitTunnel::new(rules, resolver.clone()).await?;
    crate::split_tunnel::configure_server_bypass(&split, &server_hosts).await;
    let route = |route| match route {
        RoutingDecision::Tunnel => "VPN 隧道",
        RoutingDecision::Bypass => "直连",
        RoutingDecision::Block => "拦截",
    };
    let host = match target {
        url::Host::Domain(host) => host,
        ip => {
            let ip = ip.to_string();
            let (decision, reason, _) = split.explain_connection(&ip).await;
            return Ok(json!({"target":ip,"connection":route(decision),"reason":reason}));
        }
    };
    let (dns, _, mut reason) = split.explain_dns(&host).await;
    let (connection, connection_reason, addresses) = split.explain_connection(&host).await;
    let bootstrap = std::iter::once(config.server_address.as_str())
        .chain(config.extra_servers.iter().map(|s| s.address.as_str()))
        .filter_map(|s| url::Url::parse(s).ok())
        .any(|s| s.host_str().is_some_and(|s| s.trim_end_matches('.').eq_ignore_ascii_case(&host)))
        || config.dns_proxy.nameservers.iter().filter_map(|s| doh_upstream_hostname(s))
            .any(|s| s.eq_ignore_ascii_case(&host));
    let dns = if bootstrap {
        reason = "VPN 或 DoH 上游域名由本地 DNS 解析";
        RoutingDecision::Bypass
    } else { dns };
    let (a, aaaa, other) = match dns {
        RoutingDecision::Bypass => ("本地 DNS 上游", "本地 DNS 上游", "本地 DNS 上游"),
        RoutingDecision::Block => ("拦截", "拦截", "拦截"),
        RoutingDecision::Tunnel => ("VPN 隧道", "本地返回无记录", "本地 DNS 上游"),
    };
    Ok(json!({"target":host,"connection":route(connection),"reason":connection_reason,"dnsReason":reason,"dnsEnabled":config.dns_proxy.enabled,
        "a":a,"aaaa":aaaa,"other":other,"addresses":addresses}))
}

fn validate(value: &Value) -> Result<ClientConfig> {
    let config: ClientConfig = serde_json::from_value(value.clone()).context("配置字段类型错误")?;
    config.dns_proxy.validate_system_dns(&config.tun)?;
    anyhow::ensure!(
        config.performance.worker_threads > 0,
        "performance.worker_threads 必须大于 0"
    );
    for domain in config.split_tunnel.bypass_domains.iter().chain(&config.split_tunnel.tunnel_domains) {
        anyhow::ensure!(matches!(route_target(domain)?, url::Host::Domain(_)) && domain.trim().is_ascii(),
            "自定义域名规则须填写 ASCII 域名：{domain}");
    }
    for cidr in config.split_tunnel.bypass_networks.iter().chain(&config.split_tunnel.tunnel_networks) {
        cidr.trim().parse::<IpNetwork>().with_context(|| format!("无效网段：{cidr}"))?;
    }
    let server = url::Url::parse(&config.server_address).context("server_address 不是有效地址")?;
    anyhow::ensure!(
        matches!(server.scheme(), "ws" | "wss") && server.host_str().is_some(),
        "server_address 必须使用 ws:// 或 wss://"
    );
    for (name, address, enabled) in [
        ("socks5", config.socks5.listen_address.as_str(), !config.tun.enabled),
        (
            "http_proxy",
            config.http_proxy.listen_address.as_str(),
            config.http_proxy.enabled,
        ),
        (
            "dns_proxy",
            config.dns_proxy.effective_listener(),
            config.dns_proxy.enabled,
        ),
        (
            "dashboard",
            config.dashboard.listen_address.as_str(),
            config.dashboard.enabled,
        ),
    ] {
        if enabled {
            address
                .parse::<SocketAddr>()
                .with_context(|| format!("{name}.listen_address 必须为 IP:端口"))?;
        }
    }
    if config.dns_proxy.enabled {
        let upstreams = if config.tun.enabled && config.dns_proxy.nameservers.is_empty() {
            &config.tun.dns_servers
        } else {
            &config.dns_proxy.nameservers
        };
        rvpn_split_tunnel::dns_cache::DnsUpstreams::new(upstreams)?
            .validate_listener(config.dns_proxy.effective_listener().parse()?)?;
    }
    config.socks5.validate_pool()?;
    anyhow::ensure!(config.logging.max_files > 0, "logging.max_files 必须大于 0");
    config
        .logging
        .level
        .parse::<tracing_subscriber::filter::LevelFilter>()
        .context("logging.level 无效")?;
    let mut allow = Vec::new();
    for cidr in &config.dashboard.allow_cidrs {
        allow.push(
            cidr.parse::<IpNetwork>()
                .context("dashboard.allow_cidrs 无效")?,
        );
    }
    anyhow::ensure!(
        !config.dashboard.enabled || !allow.is_empty(),
        "启用面板时 allow_cidrs 不能为空"
    );
    anyhow::ensure!(
        !config.tun.enabled || (config.extra_servers.is_empty() && config.routing.is_empty()),
        "TUN 模式不支持多服务器路由"
    );
    for auth in [
        (
            &config.socks5.auth_enabled,
            &config.socks5.auth_username,
            &config.socks5.auth_password,
        ),
        (
            &config.http_proxy.auth_enabled,
            &config.http_proxy.auth_username,
            &config.http_proxy.auth_password,
        ),
    ] {
        anyhow::ensure!(
            !*auth.0
                || (auth.1.as_ref().is_some_and(|s| !s.is_empty())
                    && auth.2.as_ref().is_some_and(|s| !s.is_empty())),
            "开启代理认证时必须填写用户名和密码"
        );
    }
    let mut names = std::collections::HashSet::new();
    for entry in &config.extra_servers {
        anyhow::ensure!(
            !entry.name.is_empty() && entry.name != "default" && names.insert(&entry.name),
            "服务器名称不能为空、重复或使用 default"
        );
        let url = url::Url::parse(&entry.address)?;
        anyhow::ensure!(
            matches!(url.scheme(), "ws" | "wss") && url.host_str().is_some(),
            "服务器地址必须使用 ws:// 或 wss://"
        );
    }
    for (name, rule) in &config.routing {
        anyhow::ensure!(
            name == "default" || names.contains(name),
            "路由引用了不存在的节点: {name}"
        );
        for ip in &rule.ips {
            anyhow::ensure!(
                ip.parse::<std::net::IpAddr>().is_ok() || ip.parse::<IpNetwork>().is_ok(),
                "无效路由 IP 或 CIDR: {ip}"
            );
        }
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    fn panel(directory: &std::path::Path, extension: &str) -> Arc<ControlPanel> {
        let path = directory.join(format!("client.{extension}"));
        std::fs::write(&path, if extension == "json" { "{}" } else { "" }).unwrap();
        let mut active = ClientConfig::default();
        active.dashboard.enabled = true;
        Arc::new(ControlPanel::new(path, active, None).unwrap())
    }

    #[tokio::test]
    async fn route_inspection_distinguishes_dns_and_connection_rules() {
        let mut config = ClientConfig::default();
        config.split_tunnel.enabled = true;
        config.dns_proxy.enabled = true;
        config.split_tunnel.tunnel_domains.push("example.test".into());
        config.split_tunnel.tunnel_networks.push("192.0.2.0/24".into());
        let domain = inspect_route(config.clone(), "A.Example.Test.").await.unwrap();
        assert_eq!(domain["a"], "VPN 隧道");
        assert_eq!(domain["reason"], "命中隧道域名规则");
        assert_eq!(inspect_route(config, "192.0.2.9").await.unwrap()["connection"], "VPN 隧道");
    }

    #[tokio::test]
    async fn route_inspection_explains_automatic_server_bypass() {
        let mut config = ClientConfig::default();
        config.server_address = "wss://192.0.2.9:443/ws".into();
        config.split_tunnel.enabled = true;
        config.split_tunnel.tunnel_networks.push("0.0.0.0/0".into());
        let result = inspect_route(config.clone(), "192.0.2.9").await.unwrap();
        assert_eq!(result["connection"], "直连");
        assert!(result["reason"].as_str().unwrap().contains("防止循环代理"));
        config.split_tunnel.enabled = false;
        assert_eq!(inspect_route(config, "192.0.2.9").await.unwrap()["connection"], "直连");
    }

    #[tokio::test]
    async fn save_round_trips_toml_and_json_and_rejects_stale_revisions() {
        for extension in ["toml", "json"] {
            let directory = tempfile::tempdir().unwrap();
            let panel = panel(directory.path(), extension);
            let before = panel.configuration().unwrap();
            let mut config = before["config"].clone();
            config["prekey_bundle"] = json!("./bundle.json");
            config["logging"]["directory"] = json!("./logs");
            config["future_option"] = json!("preserve me");
            config["network"]["dns_servers"] = json!(["ignored-legacy-value"]);
            config["network"]["prefer_ipv4"] = json!(true);
            let request =
                json!({"method":"config.save","revision":before["revision"],"config":config});
            let saved = panel.command(&request).await.unwrap();
            assert!(!saved["restart_required"].as_bool().unwrap());
            assert!(saved["pending_changes"].as_bool().unwrap());
            assert_eq!(saved["config"]["future_option"], "preserve me");
            assert!(saved["config"]["network"].get("dns_servers").is_none());
            assert!(saved["config"]["network"].get("prefer_ipv4").is_none());
            let loaded = ClientConfig::load(&panel.path).unwrap();
            assert_eq!(
                loaded.prekey_bundle.unwrap(),
                directory.path().join("bundle.json")
            );
            assert_eq!(
                loaded.logging.directory.unwrap(),
                directory.path().join("./logs")
            );
            let bytes = std::fs::read(&panel.path).unwrap();
            assert!(panel
                .command(&request)
                .await
                .unwrap_err()
                .to_string()
                .contains("重新加载"));
            assert_eq!(std::fs::read(&panel.path).unwrap(), bytes);
        }
    }

    #[tokio::test]
    async fn legacy_ech_setting_can_be_saved_from_the_panel() {
        let directory = tempfile::tempdir().unwrap();
        let panel = panel(directory.path(), "toml");
        std::fs::write(&panel.path, "[network]\nrequire_ech = true\n").unwrap();
        let current = panel.configuration().unwrap();
        assert_eq!(current["config"]["network"]["ech_mode"], "prefer");
        assert!(current["config"]["network"].get("require_ech").is_none());
        panel.command(&json!({"method":"config.save", "revision":current["revision"], "config":current["config"]})).await.unwrap();
        assert_eq!(ClientConfig::load(&panel.path).unwrap().network.ech_mode, crate::config::EchMode::Prefer);
    }

    #[test]
    fn tun_fallback_upstream_cannot_recurse_into_the_listener() {
        let mut config = serde_json::to_value(ClientConfig::default()).unwrap();
        config["tun"]["enabled"] = json!(true);
        config["dns_proxy"]["enabled"] = json!(true);
        config["dns_proxy"]["listen_address"] = json!("127.0.0.1:53");
        config["dns_proxy"]["nameservers"] = json!([]);
        config["tun"]["dns_servers"] = json!(["127.0.0.1"]);
        assert!(validate(&config).unwrap_err().to_string().contains("代理自身"));
        config["tun"]["dns_servers"] = json!(["127.0.0.1:5353"]);
        validate(&config).unwrap();
    }

    #[tokio::test]
    async fn legacy_tun_ip_is_removed_and_routes_are_preserved() {
        let directory = tempfile::tempdir().unwrap();
        let panel = panel(directory.path(), "toml");
        std::fs::write(&panel.path, "[tun]\nip_address = '10.200.0.2/24'\nroutes = ['203.0.113.0/24']\n").unwrap();
        let current = panel.configuration().unwrap();
        let tun = &current["config"]["tun"];
        assert!(tun.get("ip_address").is_none());
        assert_eq!(tun["routes"], json!(["203.0.113.0/24"]));
        panel.command(&json!({"method":"config.save","revision":current["revision"],"config":current["config"]})).await.unwrap();
        let config = ClientConfig::load(&panel.path).unwrap();
        assert_eq!(config.tun.routes, ["203.0.113.0/24"]);
        assert!(!std::fs::read_to_string(&panel.path).unwrap().contains("ip_address"));
    }

    #[tokio::test]
    async fn snake_case_split_tunnel_fields_remain_editable() {
        let directory = tempfile::tempdir().unwrap();
        let panel = panel(directory.path(), "toml");
        std::fs::write(
            &panel.path,
            "[split_tunnel]\nblock_ads = true\nbuiltin_bypass_countries = ['CN','HK']\n",
        )
        .unwrap();
        let current = panel.configuration().unwrap();
        assert_eq!(current["config"]["split_tunnel"]["blockAds"], true);
        panel.command(&json!({"method":"config.save", "revision":current["revision"], "config":current["config"]})).await.unwrap();
        assert!(
            ClientConfig::load(&panel.path)
                .unwrap()
                .split_tunnel
                .block_ads
        );
    }

    #[tokio::test]
    async fn invalid_config_never_changes_disk() {
        let directory = tempfile::tempdir().unwrap();
        let panel = panel(directory.path(), "toml");
        let current = panel.configuration().unwrap();
        let mut config = current["config"].clone();
        config["server_address"] = json!("https://invalid.example");
        assert!(panel
            .command(
                &json!({"method":"config.save", "revision":current["revision"], "config":config})
            )
            .await
            .is_err());
        assert_eq!(std::fs::read_to_string(&panel.path).unwrap(), "");
    }

    #[test]
    fn host_validation_blocks_rebinding_and_wrong_ports() {
        let local = "127.0.0.1:9800".parse().unwrap();
        assert!(valid_host("127.0.0.1:9800", local));
        assert!(valid_host("localhost:9800", local));
        assert!(!valid_host("evil.example:9800", local));
        assert!(!valid_host("127.0.0.1:9801", local));
        assert!(!valid_host("evil@127.0.0.1:9800", local));
        assert!(valid_host("[::1]:9800", "[::1]:9800".parse().unwrap()));
    }

    async fn start(panel: Arc<ControlPanel>, allow: Vec<IpNetwork>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(
            listener,
            Arc::new(DashboardState::new()),
            Arc::new(allow),
            panel,
        ));
        address
    }

    async fn rpc(
        ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
        message: Value,
    ) -> Value {
        ws.send(Message::Text(message.to_string())).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let event: Value =
                    serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap())
                        .unwrap();
                if event["type"] == "response" {
                    return event;
                }
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn websocket_reads_validates_and_saves_over_the_wire() {
        let directory = tempfile::tempdir().unwrap();
        let panel = panel(directory.path(), "toml");
        let address = start(panel.clone(), vec!["127.0.0.0/8".parse().unwrap()]).await;
        let mut request = format!("ws://{address}/ws").into_client_request().unwrap();
        request
            .headers_mut()
            .insert("origin", format!("http://{address}").parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        let session: Value =
            serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(session["type"], "session");
        let valid = rpc(
            &mut ws,
            json!({"id":1,"method":"config.validate","config":session["data"]["config"]}),
        )
        .await;
        assert_eq!(valid["ok"], true);
        let mut config = session["data"]["config"].clone();
        config["socks5"]["listen_address"] = json!("127.0.0.1:2080");
        let saved = rpc(&mut ws, json!({"id":2,"method":"config.save","config":config,"revision":session["data"]["revision"]})).await;
        assert_eq!(saved["ok"], true, "{saved}");
        assert_eq!(
            ClientConfig::load(&panel.path)
                .unwrap()
                .socks5
                .listen_address,
            "127.0.0.1:2080"
        );
    }

    #[tokio::test]
    async fn websocket_rejects_foreign_origin_and_disallowed_peers() {
        let directory = tempfile::tempdir().unwrap();
        let panel = panel(directory.path(), "toml");
        for (origin_allowed, cidr) in [(false, "127.0.0.0/8"), (true, "192.168.0.0/16")] {
            let address = start(panel.clone(), vec![cidr.parse().unwrap()]).await;
            let mut request = format!("ws://{address}/ws").into_client_request().unwrap();
            request.headers_mut().insert(
                "origin",
                if origin_allowed {
                    format!("http://{address}")
                } else {
                    "https://evil.example".into()
                }
                .parse()
                .unwrap(),
            );
            let error = tokio_tungstenite::connect_async(request).await.unwrap_err();
            match error {
                tokio_tungstenite::tungstenite::Error::Http(response) => {
                    assert_eq!(response.status(), 403)
                }
                other => panic!("{other}"),
            }
        }
    }

    #[tokio::test]
    async fn embedded_page_and_head_work_without_external_assets() {
        let directory = tempfile::tempdir().unwrap();
        let address = start(
            panel(directory.path(), "toml"),
            vec!["127.0.0.0/8".parse().unwrap()],
        )
        .await;
        for method in ["GET", "HEAD"] {
            let mut socket = TcpStream::connect(address).await.unwrap();
            socket
                .write_all(format!("{method} / HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut bytes = Vec::new();
            socket.read_to_end(&mut bytes).await.unwrap();
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.starts_with("HTTP/1.1 200 OK"));
            assert!(text.contains("frame-ancestors 'none'"));
            assert_eq!(text.contains("<div id=\"root\">"), method == "GET");
        }
    }
}

impl ControlPanel {
    pub fn attach_applier(&self, sender: tokio::sync::mpsc::Sender<ApplyRequest>) {
        *self.applier.lock().unwrap_or_else(|e| e.into_inner()) = Some(sender);
    }

    pub fn set_active(&self, config: ClientConfig, revision: String, dns_warning: Option<String>) {
        *self.active.write().unwrap_or_else(|e| e.into_inner()) = (config, revision, dns_warning);
        *self.runtime_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn set_dns_warning(&self, warning: Option<String>) {
        self.active.write().unwrap_or_else(|e| e.into_inner()).2 = warning;
    }

    pub fn set_dashboard(&self, dashboard: crate::config::DashboardConfig) {
        self.active.write().unwrap_or_else(|e| e.into_inner()).0.dashboard = dashboard;
    }

    fn peer_allowed(&self, peer: SocketAddr) -> bool {
        let ip = peer.ip().to_canonical();
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        active.0.dashboard.enabled
            && active
                .0
                .dashboard
                .allow_cidrs
                .iter()
                .filter_map(|cidr| cidr.parse::<IpNetwork>().ok())
                .any(|net| net.contains(ip))
    }
    pub fn set_runtime_error(&self, error: String) {
        *self.runtime_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(error);
    }

    fn stats(&self, state: &DashboardState) -> Result<Value> {
        let mut stats: Value = serde_json::from_str(&render_stats_json(state, now_unix()))?;
        stats["runtime_error"] =
            json!(*self.runtime_error.lock().unwrap_or_else(|e| e.into_inner()));
        Ok(stats)
    }

    pub fn new(path: PathBuf, active: ClientConfig, setup_listen_override: Option<String>) -> Result<Self> {
        let bytes = std::fs::read(&path).context("无法读取控制面板配置文件")?;
        Ok(Self {
            path,
            setup_listen_override,
            active: std::sync::RwLock::new((active, revision(&bytes), None)),
            writes: Mutex::new(()),
            runtime_error: std::sync::Mutex::new(None),
            applier: std::sync::Mutex::new(None),
            connections: Arc::new(tokio::sync::Semaphore::new(32)),
            auth_sessions: std::sync::RwLock::new(std::collections::HashSet::new()),
        })
    }

    fn auth_required(&self, local: SocketAddr) -> bool {
        if !local.ip().is_loopback() {
            return true;
        }
        let listen = self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .dashboard
            .listen_address
            .clone();
        if let Ok(addr) = listen.parse::<SocketAddr>() {
            return !addr.ip().is_loopback();
        }
        false
    }

    fn auth_file_path(&self) -> PathBuf {
        self.path.with_file_name("panel-auth.json")
    }

    fn read_auth_record(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let data = std::fs::read(self.auth_file_path()).ok()?;
        let value: Value = serde_json::from_slice(&data).ok()?;
        let salt = hex::decode(value.get("salt")?.as_str()?).ok()?;
        let hash = hex::decode(value.get("hash")?.as_str()?).ok()?;
        if salt.len() == 16 && hash.len() == 32 {
            Some((salt, hash))
        } else {
            None
        }
    }

    fn has_password(&self) -> bool {
        self.read_auth_record().is_some()
    }

    fn derive_password_hash(salt: &[u8], password: &str) -> [u8; 32] {
        let mut digest = [0u8; 32];
        rvpn_core::crypto::hkdf_derive_into(
            salt,
            password.as_bytes(),
            b"rvpn-panel-auth-v1",
            &mut digest,
        );
        for round in 1u32..5_000 {
            let mut next = [0u8; 32];
            rvpn_core::crypto::hkdf_derive_into(
                salt,
                &digest,
                &round.to_le_bytes(),
                &mut next,
            );
            digest = next;
        }
        digest
    }

    fn issue_session_token(&self) -> String {
        use rand::RngCore as _;
        let mut buf = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut buf);
        let token = hex::encode(buf);
        let mut sessions = self.auth_sessions.write().unwrap_or_else(|e| e.into_inner());
        if sessions.len() >= 128 {
            sessions.clear();
        }
        sessions.insert(token.clone());
        token
    }

    fn setup_password(&self, password: &str) -> Result<String> {
        anyhow::ensure!(password.len() >= 6, "密码长度至少需要 6 位");
        anyhow::ensure!(!self.has_password(), "控制面板密码已设置，请直接登录");
        let salt: [u8; 16] = rand::random();
        let hash = Self::derive_password_hash(&salt, password);
        let payload = serde_json::to_vec_pretty(&json!({
            "salt": hex::encode(salt),
            "hash": hex::encode(hash),
        }))?;
        let auth_path = self.auth_file_path();
        let parent = auth_path.parent().unwrap_or_else(|| std::path::Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        use std::io::Write as _;
        temp.write_all(&payload)?;
        temp.as_file().sync_all()?;
        temp.persist(&auth_path)
            .map_err(|e| e.error)
            .context("无法保存控制面板密码文件")?;
        Ok(self.issue_session_token())
    }

    fn verify_login(&self, password: &str) -> Result<Option<String>> {
        let Some((salt, expected_hash)) = self.read_auth_record() else {
            anyhow::bail!("尚未设置控制面板密码");
        };
        let actual_hash = Self::derive_password_hash(&salt, password);
        if rvpn_core::crypto::constant_time_eq(&actual_hash, &expected_hash) {
            Ok(Some(self.issue_session_token()))
        } else {
            Ok(None)
        }
    }

    fn session_valid(&self, cookie_header: Option<&str>) -> bool {
        let Some(cookies) = cookie_header else {
            return false;
        };
        for pair in cookies.split(';') {
            if let Some((name, val)) = pair.trim().split_once('=') {
                if name.trim() == "rvpn_panel_session" {
                    let sessions = self.auth_sessions.read().unwrap_or_else(|e| e.into_inner());
                    return sessions.contains(val.trim());
                }
            }
        }
        false
    }

    fn parse_document(&self, bytes: &[u8]) -> Result<Value> {
        let input: Value = if self.path.extension().is_some_and(|ext| ext == "json") {
            serde_json::from_slice(bytes)?
        } else {
            serde_json::to_value(toml::from_str::<toml::Value>(std::str::from_utf8(bytes)?)?)?
        };
        // Normalize serde aliases (split_tunnel accepts both snake_case and
        // camelCase) before merging, avoiding duplicate fields on save.
        let parsed: ClientConfig = serde_json::from_value(input.clone())?;
        let mut defaults = serde_json::to_value(parsed)?;
        let mut input = input;
        remove_retired_fields(&mut input);
        if let Some(network) = input.get_mut("network").and_then(Value::as_object_mut) {
            // The typed config already converted this alias to the canonical mode.
            network.remove("require_ech");
        }
        if let Some(Value::Object(split)) = input.get_mut("split_tunnel") {
            let canonical = defaults["split_tunnel"]
                .as_object()
                .context("Invalid split tunnel config")?;
            let old = std::mem::take(split);
            for (name, value) in old {
                let mut words = name.split('_');
                let mut camel = words.next().unwrap_or("").to_string();
                for word in words {
                    let mut chars = word.chars();
                    if let Some(first) = chars.next() {
                        camel.extend(first.to_uppercase());
                        camel.extend(chars);
                    }
                }
                split.insert(
                    if canonical.contains_key(&camel) {
                        camel
                    } else {
                        name
                    },
                    value,
                );
            }
        }
        merge_defaults(&mut defaults, input);
        Ok(defaults)
    }

    pub fn configuration(&self) -> Result<Value> {
        let bytes = std::fs::read(&self.path)?;
        let revision = revision(&bytes);
        let (mut config, config_error) = match self.parse_document(&bytes) {
            Ok(config) => (config, false),
            Err(_) => (serde_json::to_value(setup_config())?, true),
        };
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        let pending = revision != active.1;
        let running = &active.0;
        let awaiting_import = running.dashboard.enabled && crate::runtime_control::awaits_server_import(running);
        if awaiting_import && !pending {
            if let Some(address) = &self.setup_listen_override {
                config["dashboard"]["listen_address"] = json!(address);
            }
        }
        Ok(
            json!({"config":config, "revision":revision, "path":self.path,
            "restart_required":false, "pending_changes":pending, "config_error":config_error,
            "runtime":{"server_address":running.server_address,"tun":running.tun.enabled,
                "awaiting_server_import":awaiting_import,
                "socks5":running.socks5.listen_address,"http_proxy":running.http_proxy.listen_address,
                "system_dns_supported":cfg!(any(windows, target_os = "linux", target_os = "macos")),
                "dns_proxy":running.dns_proxy.effective_listener(),"dns_warning":active.2,
                "dashboard":running.dashboard}, "version":env!("CARGO_PKG_VERSION")}),
        )
    }

    async fn command(&self, request: &Value) -> Result<Value> {
        match request["method"].as_str().unwrap_or("") {
            "rules.inspect" => {
                let config = self.active.read().unwrap_or_else(|e| e.into_inner()).0.clone();
                tokio::time::timeout(Duration::from_secs(15),
                    inspect_route(config, request["target"].as_str().unwrap_or("")))
                    .await.context("分流查询超时，请检查 DNS 上游")?
            }
            "rules.update" => {
                let _lock = self.writes.lock().await;
                let source = rvpn_split_tunnel::subscriptions::Source::parse(request["source"].as_str().unwrap_or(""))?;
                let config = self.active.read().unwrap_or_else(|e| e.into_inner()).0.clone();
                anyhow::ensure!(!config.tun.enabled, "规则更新需要 SOCKS5 代理，请先切换到代理模式");
                let mut endpoint: SocketAddr = config.socks5.listen_address.parse()?;
                anyhow::ensure!(endpoint.port() != 0, "规则更新需要固定的 SOCKS5 监听端口");
                if endpoint.ip().is_unspecified() {
                    endpoint.set_ip(match endpoint.ip() {
                        std::net::IpAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
                        std::net::IpAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
                    });
                }
                let mut proxy = url::Url::parse(&format!("socks5h://{endpoint}"))?;
                if config.socks5.auth_enabled {
                    proxy.set_username(config.socks5.auth_username.as_deref().context("SOCKS5 用户名缺失")?)
                        .map_err(|_| anyhow::anyhow!("无效的 SOCKS5 用户名"))?;
                    proxy.set_password(config.socks5.auth_password.as_deref())
                        .map_err(|_| anyhow::anyhow!("无效的 SOCKS5 密码"))?;
                }
                let store = config.split_tunnel.subscriptions.context("规则订阅尚未初始化")?;
                Ok(json!({"domains":store.update(source, proxy.as_str()).await?}))
            }
            "server.import" => crate::server_link::prepare(&self.path, &request["config"],
                request["link"].as_str().context("缺少服务器链接")?,
                request["replace_primary"].as_bool().unwrap_or(false)),
            "server.export" => {
                let config = self.active.read().unwrap_or_else(|e| e.into_inner()).0.clone();
                Ok(json!({"link":crate::server_link::export(&config)?}))
            }
            "config.get" => self.configuration(),
            "config.validate" => {
                validate(&request["config"])?;
                Ok(json!({"valid":true}))
            }
            "config.save" => {
                validate(&request["config"])?;
                let _lock = self.writes.lock().await;
                let mut file_lock = fslock::LockFile::open(&self.path.with_extension("import.lock"))?;
                anyhow::ensure!(file_lock.try_lock()?, "其他程序正在保存配置，请稍后再试");
                let previous = std::fs::read(&self.path)?;
                let current = revision(&previous);
                anyhow::ensure!(
                    request["revision"].as_str() == Some(&current),
                    "配置已被其他页面或程序修改，请重新加载后再保存"
                );
                let mut config = request["config"].clone();
                remove_retired_fields(&mut config);
                let body = if self.path.extension().is_some_and(|ext| ext == "json") {
                    serde_json::to_string_pretty(&config)?
                } else {
                    toml::to_string_pretty(&without_nulls(config))?
                };
                // Preserve file permissions and replace atomically on every OS.
                let parent = self.path.parent().context("配置文件没有父目录")?;
                let mut file = tempfile::NamedTempFile::new_in(parent)?;
                let metadata = std::fs::metadata(&self.path)?;
                preserve_config_metadata(file.as_file(), &metadata)?;
                use std::io::Write;
                file.write_all(body.as_bytes())?;
                file.as_file().sync_all()?;
                file.persist(&self.path).context("无法保存配置文件")?;
                let applier = self
                    .applier
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(applier) = applier {
                    let result = async {
                        let config = ClientConfig::load(&self.path)?;
                        let (reply, receiver) = tokio::sync::oneshot::channel();
                        applier
                            .send(ApplyRequest {
                                config,
                                revision: revision(body.as_bytes()),
                                reply,
                            })
                            .await
                            .map_err(|_| anyhow::anyhow!("配置应用器已停止"))?;
                        // The supervisor always replies, including worker failures.
                        receiver
                            .await
                            .context("配置应用器意外停止")?
                            .map_err(anyhow::Error::msg)
                    }
                    .await;
                    if let Err(error) = result {
                        let mut rollback = tempfile::NamedTempFile::new_in(parent)?;
                        preserve_config_metadata(rollback.as_file(), &metadata)?;
                        rollback.write_all(&previous)?;
                        rollback.as_file().sync_all()?;
                        rollback.persist(&self.path).context("无法恢复原配置文件")?;
                        anyhow::bail!("配置应用失败，已恢复原配置文件：{error:#}");
                    }
                }
                tracing::info!("Control panel saved configuration: {}", self.path.display());
                self.configuration()
            }
            "ping" => Ok(json!({"pong":true})),
            _ => anyhow::bail!("不支持的操作"),
        }
    }
}

pub async fn serve(
    listener: TcpListener,
    state: Arc<DashboardState>,
    allow: Arc<Vec<IpNetwork>>,
    panel: Arc<ControlPanel>,
) {
    // Bound concurrent sessions, including slow HTTP readers.
    let limit = panel.connections.clone();
    loop {
        match listener.accept().await {
            Ok((socket, peer)) => {
                let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                    continue;
                };
                let (state, allow, panel) = (state.clone(), allow.clone(), panel.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = connection(socket, peer, state, allow, panel).await {
                        tracing::debug!("Control panel connection: {error:#}");
                    }
                });
            }
            Err(error) => {
                tracing::warn!("Control panel accept: {error}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

fn valid_host(host: &str, local: SocketAddr) -> bool {
    let Ok(url) = url::Url::parse(&format!("http://{host}")) else {
        return false;
    };
    if url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default() != Some(local.port())
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return false;
    }
    let Some(name) = url.host_str() else {
        return false;
    };
    let name = name.trim_matches(['[', ']']);
    (name == "localhost" && local.ip().is_loopback())
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip == local.ip())
}

async fn response(
    socket: &mut TcpStream,
    status: &str,
    mime: &str,
    body: &[u8],
    head: bool,
) -> Result<()> {
    response_with_cookie(socket, status, mime, body, head, None).await
}

async fn response_with_cookie(
    socket: &mut TcpStream,
    status: &str,
    mime: &str,
    body: &[u8],
    head: bool,
    cookie: Option<&str>,
) -> Result<()> {
    // The production bundle is a single local file; no CDN or external calls.
    // Safari does not consistently map connect-src 'self' to the ws scheme.
    let local = socket.local_addr()?;
    let websocket_sources = if local.ip().is_loopback() {
        format!("ws://{local} ws://localhost:{}", local.port())
    } else {
        format!("ws://{local}")
    };
    let cookie_line = cookie
        .map(|c| format!("Set-Cookie: {c}\r\n"))
        .unwrap_or_default();
    let header = format!("HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n{cookie_line}Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src data:; img-src data:; connect-src 'self' {websocket_sources}; frame-ancestors 'none'; base-uri 'none'\r\n\r\n", body.len());
    socket.write_all(header.as_bytes()).await?;
    if !head {
        socket.write_all(body).await?;
    }
    Ok(())
}

async fn read_request_body(
    socket: &mut TcpStream,
    initial: &[u8],
    content_length: usize,
) -> Result<Vec<u8>> {
    anyhow::ensure!(content_length <= 4096, "Request body too large");
    let mut body = initial.to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        let mut chunk = [0u8; 512];
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = tokio::time::timeout(
            Duration::from_secs(5),
            socket.read(&mut chunk[..to_read]),
        )
        .await??;
        if n == 0 {
            anyhow::bail!("Incomplete HTTP body");
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

async fn connection(
    mut socket: TcpStream,
    peer: SocketAddr,
    state: Arc<DashboardState>,
    allow: Arc<Vec<IpNetwork>>,
    panel: Arc<ControlPanel>,
) -> Result<()> {
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut chunk = [0u8; 1024];
            let count = socket.read(&mut chunk).await?;
            if count == 0 {
                return Err(anyhow::anyhow!("Incomplete HTTP request"));
            }
            bytes.extend_from_slice(&chunk[..count]);
            anyhow::ensure!(bytes.len() <= 8192, "HTTP headers too large");
            if bytes.windows(4).any(|s| s == b"\r\n\r\n") {
                return Ok(());
            }
        }
    })
    .await??;
    let live_policy = panel
        .applier
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();
    if !(if live_policy {
        panel.peer_allowed(peer)
    } else {
        allow.iter().any(|net| net.contains(peer.ip()))
    }) {
        return response(
            &mut socket,
            "403 Forbidden",
            "text/plain",
            b"forbidden",
            false,
        )
        .await;
    }
    let end = bytes.windows(4).position(|s| s == b"\r\n\r\n").unwrap() + 4;
    let text = std::str::from_utf8(&bytes[..end])?;
    let mut lines = text.split("\r\n");
    let first: Vec<_> = lines.next().unwrap_or("").split_whitespace().collect();
    anyhow::ensure!(first.len() == 3, "Invalid HTTP request");
    let (method, path) = (first[0], first[1]);
    let mut headers = std::collections::HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').context("Invalid HTTP header")?;
        anyhow::ensure!(
            headers
                .insert(name.to_ascii_lowercase(), value.trim())
                .is_none(),
            "Duplicate HTTP header"
        );
    }
    let host = headers.get("host").copied().unwrap_or("");
    let local_addr = socket.local_addr()?;
    if !valid_host(host, local_addr) {
        return response(
            &mut socket,
            "403 Forbidden",
            "text/plain",
            b"invalid host",
            false,
        )
        .await;
    }
    let auth_required = panel.auth_required(local_addr);
    let authenticated = !auth_required || panel.session_valid(headers.get("cookie").copied());

    if path == "/api/auth/status" && method == "GET" {
        let body = json!({
            "required": auth_required,
            "configured": panel.has_password(),
            "authenticated": authenticated,
        })
        .to_string();
        return response(
            &mut socket,
            "200 OK",
            "application/json",
            body.as_bytes(),
            false,
        )
        .await;
    }

    if (path == "/api/auth/setup" || path == "/api/auth/login") && method == "POST" {
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let body = read_request_body(&mut socket, &bytes[end..], content_len).await?;
        let parsed: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                let err = json!({"ok": false, "error": "请求格式无效"}).to_string();
                return response(&mut socket, "400 Bad Request", "application/json", err.as_bytes(), false).await;
            }
        };
        let Some(password) = parsed.get("password").and_then(Value::as_str) else {
            let err = json!({"ok": false, "error": "缺少密码字段"}).to_string();
            return response(&mut socket, "400 Bad Request", "application/json", err.as_bytes(), false).await;
        };
        if path == "/api/auth/setup" {
            match panel.setup_password(password) {
                Ok(token) => {
                    let cookie = format!("rvpn_panel_session={token}; Path=/; HttpOnly; SameSite=Strict");
                    return response_with_cookie(
                        &mut socket,
                        "200 OK",
                        "application/json",
                        br#"{"ok":true}"#,
                        false,
                        Some(&cookie),
                    )
                    .await;
                }
                Err(error) => {
                    let err = json!({"ok": false, "error": format!("{error:#}")}).to_string();
                    return response(&mut socket, "400 Bad Request", "application/json", err.as_bytes(), false).await;
                }
            }
        } else {
            match panel.verify_login(password) {
                Ok(Some(token)) => {
                    let cookie = format!("rvpn_panel_session={token}; Path=/; HttpOnly; SameSite=Strict");
                    return response_with_cookie(
                        &mut socket,
                        "200 OK",
                        "application/json",
                        br#"{"ok":true}"#,
                        false,
                        Some(&cookie),
                    )
                    .await;
                }
                Ok(None) => {
                    let err = json!({"ok": false, "error": "密码错误"}).to_string();
                    return response(&mut socket, "401 Unauthorized", "application/json", err.as_bytes(), false).await;
                }
                Err(error) => {
                    let err = json!({"ok": false, "error": format!("{error:#}")}).to_string();
                    return response(&mut socket, "400 Bad Request", "application/json", err.as_bytes(), false).await;
                }
            }
        }
    }

    if path == "/ws" && method == "GET" {
        if !authenticated {
            return response(
                &mut socket,
                "401 Unauthorized",
                "text/plain",
                b"authentication required",
                false,
            )
            .await;
        }
        let expected_origin = format!("http://{host}");
        if headers.get("origin").copied() != Some(expected_origin.as_str()) {
            return response(
                &mut socket,
                "403 Forbidden",
                "text/plain",
                b"invalid origin",
                false,
            )
            .await;
        }
        let mut builder = Request::builder().method("GET").uri(path);
        for (name, value) in &headers {
            builder = builder.header(name, *value);
        }
        let reply = create_response(&builder.body(())?)?;
        let mut header = String::from("HTTP/1.1 101 Switching Protocols\r\n");
        for (name, value) in reply.headers() {
            header.push_str(&format!("{name}: {}\r\n", value.to_str()?));
        }
        header.push_str("\r\n");
        socket.write_all(header.as_bytes()).await?;
        let config = WebSocketConfig {
            max_message_size: Some(MAX_MESSAGE),
            max_frame_size: Some(MAX_MESSAGE),
            ..Default::default()
        };
        let mut ws = tokio_tungstenite::WebSocketStream::from_partially_read(
            socket,
            bytes[end..].to_vec(),
            Role::Server,
            Some(config),
        )
        .await;
        let session = json!({"type":"session","data":panel.configuration()?});
        ws.send(Message::Text(session.to_string())).await?;
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let mut last_configuration = panel.configuration()?;
        loop {
            if !panel.peer_allowed(peer) {
                ws.close(None).await?;
                break;
            }
            let outgoing = tokio::select! {
                _ = tick.tick() => {
                    let configuration = panel.configuration()?;
                    if configuration != last_configuration {
                        last_configuration = configuration.clone();
                        ws.send(Message::Text(json!({"type":"configuration","data":configuration}).to_string())).await?;
                    }
                    Some(json!({"type":"stats","data":panel.stats(&state)?}))
                },
                incoming = ws.next() => match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if live_policy && !panel.peer_allowed(peer) { ws.close(None).await?; break; }
                        match serde_json::from_str::<Value>(&text) {
                            Ok(request) => {
                                let result = panel.command(&request).await;
                                Some(match result {
                                    Ok(mut data) => {
                                        if request["method"] == "config.save" { data["access_allowed"] = json!(panel.peer_allowed(peer)); }
                                        json!({"type":"response","id":request["id"],"ok":true,"data":data})
                                    },
                                    Err(error) => json!({"type":"response","id":request["id"],"ok":false,"error":format!("{error:#}")}),
                                })
                            }
                            Err(_) => Some(json!({"type":"response","ok":false,"error":"消息必须为 JSON"})),
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => { ws.send(Message::Pong(payload)).await?; None }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(error)) => return Err(error.into()),
                    _ => None,
                }
            };
            if let Some(outgoing) = outgoing {
                tokio::time::timeout(
                    Duration::from_secs(10),
                    ws.send(Message::Text(outgoing.to_string())),
                )
                .await??;
            }
        }
        return Ok(());
    }
    let head = method == "HEAD";
    match (method, path) {
        ("GET" | "HEAD", "/" | "/index.html") => {
            response(
                &mut socket,
                "200 OK",
                "text/html; charset=utf-8",
                HTML,
                head,
            )
            .await
        }
        ("GET" | "HEAD", "/api/stats.json") => {
            if !authenticated {
                return response(
                    &mut socket,
                    "401 Unauthorized",
                    "text/plain",
                    b"authentication required",
                    head,
                )
                .await;
            }
            response(
                &mut socket,
                "200 OK",
                "application/json",
                render_stats_json(&state, now_unix()).as_bytes(),
                head,
            )
            .await
        }
        _ => {
            response(
                &mut socket,
                "404 Not Found",
                "text/plain",
                b"not found",
                head,
            )
            .await
        }
    }
}
