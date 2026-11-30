//! Server configuration

use std::path::{Path, PathBuf};

use anyhow::Context as _;

use serde::{Deserialize, Serialize};

/// Config wrapper for [server] section format
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConfigWrapper {
    #[serde(default)]
    server: ServerConfig,
}

/// Main server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Console and file logging settings.
    #[serde(default)]
    pub logging: rvpn_logging::LoggingConfig,
    /// Bind address
    #[serde(default = "default_bind_address")]
    pub bind_address: String,

    /// TLS certificate file
    #[serde(default = "default_tls_cert")]
    pub tls_cert_file: PathBuf,

    /// TLS private key file
    #[serde(default = "default_tls_key")]
    pub tls_key_file: PathBuf,

    /// Identity key file
    #[serde(default = "default_identity_key")]
    pub identity_key_file: PathBuf,

    /// X3DH prekey rotation hours
    #[serde(default = "default_prekey_rotation")]
    pub prekey_rotation_hours: u32,

    /// Number of one-time prekeys
    #[serde(default = "default_otpk_count")]
    pub one_time_prekey_count: u32,

    /// Decoy website root
    #[serde(default)]
    pub decoy_root: Option<PathBuf>,

    /// WebSocket path
    #[serde(default = "default_ws_path")]
    pub websocket_path: String,

    /// HTTP port for ACME challenges and redirect (disabled by default)
    #[serde(default)]
    pub http_port: Option<u16>,

    /// Redirect HTTP to HTTPS
    #[serde(default = "default_redirect_http")]
    pub redirect_http_to_https: bool,

    /// Rate limiting
    #[serde(default)]
    pub rate_limit: RateLimitConfig,

    /// Network settings
    #[serde(default)]
    pub network: NetworkConfig,

    /// TUN interface settings
    #[serde(default)]
    pub tun: TunNetworkConfig,

    /// Prekey bundle file (if specified, server will use keys from bundle instead of generating new ones)
    #[serde(default)]
    pub prekey_bundle_file: Option<PathBuf>,

    /// Automatic TLS certificates via Let's Encrypt (ACME TLS-ALPN-01).
    /// When enabled, the server obtains and renews certs itself — no proxy needed.
    #[serde(default)]
    pub acme: AcmeConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            logging: rvpn_logging::LoggingConfig::default(),
            bind_address: "0.0.0.0:443".to_string(),
            tls_cert_file: PathBuf::from("certs/cert.pem"),
            tls_key_file: PathBuf::from("certs/key.pem"),
            identity_key_file: PathBuf::from("server_identity.key"),
            prekey_rotation_hours: 168,
            one_time_prekey_count: 100,
            decoy_root: None,
            websocket_path: "/api/v1/ws".to_string(),
            http_port: None,
            redirect_http_to_https: true,
            rate_limit: RateLimitConfig::default(),
            network: NetworkConfig::default(),
            tun: TunNetworkConfig::default(),
            prekey_bundle_file: None,
            acme: AcmeConfig::default(),
        }
    }
}

/// Automatic TLS via Let's Encrypt.
///
/// When enabled, `rustls-acme` obtains certificates using the TLS-ALPN-01
/// challenge on the same `:443` listener the server already uses. No
/// separate `:80` port is needed and renewal runs in the background.
///
/// Prerequisites:
/// - Each domain in `domains` must resolve (A/AAAA) to this server.
/// - Inbound `:443` must be reachable from Let's Encrypt's validators.
/// - `cache_dir` must be writable — the ACME account key and issued certs
///   are persisted there so restarts don't hit rate limits.
///
/// Cannot be combined with a static `tls_cert_file` — startup refuses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeConfig {
    /// Enable automatic ACME certificate issuance.
    #[serde(default)]
    pub enabled: bool,

    /// Fully-qualified hostnames to obtain certificates for. Must be non-empty
    /// when `enabled = true`. First entry is the primary CN; the rest ride
    /// along as SANs.
    #[serde(default)]
    pub domains: Vec<String>,

    /// Contact URIs for the ACME account (typically `mailto:ops@example.com`).
    /// Let's Encrypt uses this for expiry warnings if a renewal ever stalls.
    #[serde(default)]
    pub contacts: Vec<String>,

    /// Directory to persist the ACME account key and issued certificates.
    /// Defaults to `"acme-cache"` beside the configuration file.
    #[serde(default = "default_acme_cache_dir")]
    pub cache_dir: PathBuf,

    /// Use the Let's Encrypt staging directory instead of production.
    /// Safe for testing — issues untrusted certs but doesn't count against
    /// production rate limits.
    #[serde(default)]
    pub staging: bool,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            domains: Vec::new(),
            contacts: Vec::new(),
            cache_dir: default_acme_cache_dir(),
            staging: false,
        }
    }
}

fn default_acme_cache_dir() -> PathBuf {
    PathBuf::from("acme-cache")
}

impl ServerConfig {
    /// Load wrapped or root-level TOML/JSON, resolving files beside the config.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let path = resolve_path(path, &std::env::current_dir()?);
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read server configuration: {}", path.display()))?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

        let mut config: Self = match ext {
            "toml" => {
                let value: toml::Value = toml::from_str(&content)?;
                if value.get("server").is_some() {
                    let wrapper: ConfigWrapper = value.try_into()?;
                    wrapper.server
                } else {
                    value.try_into()?
                }
            }
            "json" => {
                let value: serde_json::Value = serde_json::from_str(&content)?;
                if value.get("server").is_some() {
                    serde_json::from_value::<ConfigWrapper>(value)?.server
                } else {
                    serde_json::from_value(value)?
                }
            }
            _ => anyhow::bail!("Unsupported config format: {}", ext),
        };
        config.resolve_relative_paths(
            path.parent()
                .context("Configuration has no parent directory")?,
        );
        Ok(config)
    }

    /// Also used for key-generation defaults when no config file exists.
    pub fn resolve_relative_paths(&mut self, base: &Path) {
        self.logging.resolve_directory(base);
        for path in [
            Some(&mut self.tls_cert_file),
            Some(&mut self.tls_key_file),
            Some(&mut self.identity_key_file),
            self.decoy_root.as_mut(),
            self.prekey_bundle_file.as_mut(),
            Some(&mut self.acme.cache_dir),
        ]
        .into_iter()
        .flatten()
        {
            *path = resolve_path(path, base);
        }
    }
}

/// Native path handling supports ./ and ../ on Windows, Linux, and macOS.
pub fn resolve_path(path: &Path, base: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn default_bind_address() -> String {
    "0.0.0.0:443".to_string()
}

fn default_tls_cert() -> PathBuf {
    PathBuf::from("certs/cert.pem")
}

fn default_tls_key() -> PathBuf {
    PathBuf::from("certs/key.pem")
}

fn default_identity_key() -> PathBuf {
    PathBuf::from("server_identity.key")
}

fn default_prekey_rotation() -> u32 {
    168
}

fn default_otpk_count() -> u32 {
    100
}

fn default_ws_path() -> String {
    "/api/v1/ws".to_string()
}

fn default_redirect_http() -> bool {
    true
}

/// Rate limiting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Max concurrent connections per IP
    #[serde(default = "default_max_connections")]
    pub max_connections_per_ip: u32,

    /// Max handshake attempts per IP per minute
    #[serde(default = "default_max_handshakes")]
    pub max_handshakes_per_minute: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_connections_per_ip: 500,
            max_handshakes_per_minute: 2000,
        }
    }
}

fn default_max_connections() -> u32 {
    500
}

fn default_max_handshakes() -> u32 {
    2000
}

/// Network configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Enable NAT
    #[serde(default = "default_true")]
    pub nat_enabled: bool,

    /// DHCP range
    #[serde(default = "default_dhcp_range")]
    pub dhcp_range: String,

    /// DNS servers
    #[serde(default)]
    pub dns_servers: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            nat_enabled: true,
            dhcp_range: "10.200.0.0/24".to_string(),
            dns_servers: vec!["1.1.1.1".to_string()],
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_dhcp_range() -> String {
    "10.200.0.0/24".to_string()
}

/// TUN interface configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunNetworkConfig {
    /// Explicit exceptions to the user-space proxy's private-address policy.
    #[serde(default)]
    pub proxy_allow_cidrs: Vec<ip_network::IpNetwork>,

    /// Enable the server TUN interface by default.
    #[serde(default = "default_tun_enabled")]
    pub enabled: bool,

    /// TUN interface IP address (CIDR notation)
    #[serde(default = "default_tun_ip")]
    pub tun_ip: String,

    /// Optional TUN interface IPv6 address (CIDR notation, e.g. "fd00:200::1/64").
    /// When set, the server assigns paired IPv6 tunnel addresses and enables IPv6 TUN forwarding.
    #[serde(default)]
    pub tun_ipv6: Option<String>,

    /// TUN interface MTU
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,

    /// TUN interface name
    #[serde(default = "default_tun_name")]
    pub interface_name: String,

    /// DNS servers to advertise to clients via VirtualIp
    #[serde(default)]
    pub dns_servers: Vec<std::net::IpAddr>,
}

impl Default for TunNetworkConfig {
    fn default() -> Self {
        Self {
            proxy_allow_cidrs: Vec::new(),
            enabled: default_tun_enabled(),
            tun_ip: "10.200.0.1/24".to_string(),
            tun_ipv6: None,
            mtu: 1420,
            interface_name: "tun0".to_string(),
            dns_servers: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8))],
        }
    }
}

fn default_tun_enabled() -> bool {
    cfg!(target_os = "linux")
}

fn default_tun_ip() -> String {
    "10.200.0.1/24".to_string()
}

fn default_tun_mtu() -> u16 {
    1420
}

fn default_tun_name() -> String {
    "tun0".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_paths_resolve_beside_root_and_wrapped_toml_and_json() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("server config 配置");
        std::fs::create_dir(&directory).unwrap();
        let identity = rvpn_core::crypto::IdentityKey::generate();
        identity.save(&directory.join("identity.key")).unwrap();
        let raw = r#"
bind_address = "127.0.0.1:19443"
tls_cert_file = "./certs/cert.pem"
tls_key_file = "./certs/key.pem"
identity_key_file = "./identity.key"
prekey_bundle_file = "./bundle.json"
decoy_root = "./website"
[acme]
cache_dir = "./cache/acme"
[logging]
directory = "./logs"
level = "warn"
max_files = 4
"#;
        let root: ServerConfig = toml::from_str(raw).unwrap();
        let wrapped_toml = format!("[server]\n{}", raw.replace("[acme]", "[server.acme]").replace("[logging]", "[server.logging]"));
        let root_json = serde_json::to_string(&root).unwrap();
        let wrapped_json = serde_json::to_string(&ConfigWrapper { server: root }).unwrap();
        for (name, contents) in [
            ("root.toml", raw.to_string()),
            ("wrapped.toml", wrapped_toml),
            ("root.json", root_json),
            ("wrapped.json", wrapped_json),
        ] {
            let path = directory.join(name);
            std::fs::write(&path, contents).unwrap();
            let config = ServerConfig::load(&path).unwrap();
            assert_eq!(config.logging.directory, Some(directory.join("./logs")));
            assert_eq!(config.logging.level, "warn");
            assert_eq!(config.logging.max_files, 4);
            assert_eq!(config.bind_address, "127.0.0.1:19443");
            assert_eq!(config.tls_cert_file, directory.join("certs/cert.pem"));
            assert_eq!(config.tls_key_file, directory.join("certs/key.pem"));
            assert_eq!(
                config.prekey_bundle_file,
                Some(directory.join("bundle.json"))
            );
            assert_eq!(config.decoy_root, Some(directory.join("website")));
            assert_eq!(config.acme.cache_dir, directory.join("cache/acme"));
            let loaded = rvpn_core::crypto::IdentityKey::load(&config.identity_key_file).unwrap();
            assert_eq!(loaded.verifying_key, identity.verifying_key);
        }
    }

    #[test]
    fn absolute_paths_are_preserved_and_missing_destinations_need_not_exist() {
        let temp = tempfile::tempdir().unwrap();
        let config = ServerConfig {
            tls_cert_file: temp.path().join("cert.pem"),
            tls_key_file: temp.path().join("key.pem"),
            identity_key_file: temp.path().join("identity.key"),
            prekey_bundle_file: Some(temp.path().join("bundle.json")),
            decoy_root: Some(temp.path().join("site")),
            acme: AcmeConfig {
                cache_dir: temp.path().join("cache"),
                ..AcmeConfig::default()
            },
            ..ServerConfig::default()
        };
        let path = temp.path().join("server.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let loaded = ServerConfig::load(&path).unwrap();
        assert_eq!(loaded.tls_cert_file, config.tls_cert_file);
        assert_eq!(loaded.tls_key_file, config.tls_key_file);
        assert_eq!(loaded.identity_key_file, config.identity_key_file);
        assert_eq!(loaded.prekey_bundle_file, config.prekey_bundle_file);
        assert_eq!(loaded.decoy_root, config.decoy_root);
        assert_eq!(loaded.acme.cache_dir, config.acme.cache_dir);
    }

    #[test]
    fn native_relative_paths_accept_dot_and_parent_components() {
        let temp = tempfile::tempdir().unwrap();
        let executable_dir = temp.path().join("bin");
        std::fs::create_dir(&executable_dir).unwrap();
        let config = temp.path().join("server.toml");
        std::fs::write(&config, "").unwrap();
        assert_eq!(
            resolve_path(Path::new("./../server.toml"), &executable_dir)
                .canonicalize()
                .unwrap(),
            config.canonicalize().unwrap()
        );
        assert_eq!(
            resolve_path(Path::new("./server.toml"), &executable_dir),
            executable_dir.join("server.toml")
        );
        assert_eq!(resolve_path(&config, &executable_dir), config);
    }

    #[test]
    fn invalid_server_section_is_not_silently_replaced_with_defaults() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("server.toml");
        std::fs::write(&path, "[server]\nbind_address = 123\n").unwrap();
        assert!(ServerConfig::load(&path).is_err());
    }

    #[test]
    fn server_tun_defaults_and_explicit_opt_out() {
        let defaults: ConfigWrapper = toml::from_str("[server]").unwrap();
        let partial: ConfigWrapper = toml::from_str("[server.tun]\nmtu = 1400").unwrap();
        let disabled: ConfigWrapper = toml::from_str("[server.tun]\nenabled = false").unwrap();
        assert_eq!(defaults.server.tun.enabled, cfg!(target_os = "linux"));
        assert_eq!(partial.server.tun.enabled, defaults.server.tun.enabled);
        assert!(!disabled.server.tun.enabled);
    }

    #[test]
    fn packaged_server_example_loads() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../config/server.toml.example");
        // The .example suffix is for distribution; parsing uses its TOML contents.
        let contents = std::fs::read_to_string(path).unwrap();
        let wrapper: ConfigWrapper = toml::from_str(&contents).unwrap();
        assert_eq!(wrapper.server.websocket_path, "/api/v1/ws");
        assert!(wrapper.server.tun.enabled);
        assert!(!wrapper.server.acme.enabled);
    }
}
