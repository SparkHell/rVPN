// SPDX-License-Identifier: AGPL-3.0-or-later
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use rvpn_core::{
    crypto::{IdentityKey, X3DHPublicBundle},
    identity_pin,
};
use serde::Deserialize;
use std::{fs, io::Write, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    v: u8,
    address: String,
    bundle: X3DHPublicBundle,
}

fn replace_file(path: &Path, contents: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = fs::File::create(&tmp)?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::rename(tmp, path)?;
    Ok(())
}

// Only the app supplies the private directory. Never accept paths from a link.
pub(crate) fn prepare(link: &str, dir: &Path) -> Result<String> {
    let (scheme, body) = link.trim().split_once("://").context("需要 rVPN:// 链接")?;
    ensure!(
        scheme.eq_ignore_ascii_case("rvpn") && body.len() <= 8192,
        "无效的 rVPN 链接"
    );
    let data: Link = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body)?)?;
    ensure!(data.v == 1, "不支持的链接版本");
    let url = url::Url::parse(&data.address)?;
    ensure!(
        url.scheme() == "wss"
            && url.host().is_some()
            && url.port() != Some(0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.query().is_none()
            && url.path() != "/",
        "需要带路径的 WSS 地址"
    );
    let bundle = data.bundle;
    VerifyingKey::from_bytes(&bundle.identity_key)?.verify_strict(
        &bundle.signed_prekey,
        &Signature::from_bytes(&bundle.prekey_signature),
    )?;
    let pin = identity_pin::encode_identity_pin(&bundle.identity_key)?;
    let key = dir.join("identity.key");
    if !key.try_exists()? {
        let tmp = dir.join("identity.tmp");
        IdentityKey::generate().save(&tmp)?;
        fs::File::open(&tmp)?.sync_all()?;
        fs::rename(tmp, &key)?;
    }
    let identity = IdentityKey::load(&key)?;
    // Only switch the active profile after the entire inactive bundle is durable.
    // Keep server.json untouched for installations using the original preferences.
    let profile = dir.join("profile.json");
    let first = dir.join("server-a.json");
    let active = match fs::read(&profile) {
        Ok(bytes) => Some(serde_json::from_slice::<crate::ffi::TunConfig>(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let bundle_path = if active.is_some_and(|c| Path::new(&c.prekey_bundle_path) == first) {
        dir.join("server-b.json")
    } else {
        first
    };
    replace_file(&bundle_path, &serde_json::to_vec(&bundle)?)?;
    let config = serde_json::json!({
        "serverAddress":url.as_str(), "serverIdentityPin":pin,
        "identityKeyPath":key, "prekeyBundlePath":bundle_path,
        "clientPublicKey":base64::engine::general_purpose::STANDARD.encode(identity.verifying_key.to_bytes())
    }).to_string();
    replace_file(&profile, config.as_bytes())?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_checks_signature_and_keeps_identity() {
        let dir = std::env::temp_dir().join(format!("rvpn-profile-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let mut bundle = rvpn_core::crypto::X3DHResponder::new().get_public_bundle();
        let link = |address: &str, b: &X3DHPublicBundle| {
            format!(
                "rVPN://{}",
                URL_SAFE_NO_PAD
                    .encode(serde_json::json!({"v":1,"address":address,"bundle":b}).to_string())
            )
        };
        let address = "wss://127.0.0.1:8443/test";
        assert!(prepare(&link("ws://example.org/test", &bundle), &dir).is_err());
        let valid = link(address, &bundle);
        let config = prepare(&valid, &dir).unwrap();
        let profile = dir.join("profile.json");
        assert_eq!(config, fs::read_to_string(&profile).unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut parsed: crate::ffi::TunConfig = serde_json::from_str(&config).unwrap();
        assert!(parsed.server_identity_pin.is_some());
        let create = |config: &crate::ffi::TunConfig| {
            crate::android_tun::AndroidTunClient::new(config, rt.handle().clone())
        };
        create(&parsed).unwrap();
        let other = rvpn_core::crypto::X3DHResponder::new().get_public_bundle();
        let replacement = link(address, &other);
        // Simulate the final commit failing after writing the new bundle.
        fs::create_dir(dir.join("profile.tmp")).unwrap();
        assert!(prepare(&replacement, &dir).is_err());
        assert_eq!(config, fs::read_to_string(&profile).unwrap());
        create(&parsed).unwrap();
        fs::remove_dir(dir.join("profile.tmp")).unwrap();
        let next = prepare(&replacement, &dir).unwrap();
        let json = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
        assert_eq!(
            json(&config)["clientPublicKey"],
            json(&next)["clientPublicKey"]
        );
        assert_ne!(
            json(&config)["serverIdentityPin"],
            json(&next)["serverIdentityPin"]
        );
        create(&serde_json::from_str(&next).unwrap()).unwrap();
        assert_eq!(config, prepare(&valid, &dir).unwrap());
        parsed.server_identity_pin = Some("invalid".to_string());
        assert!(create(&parsed).is_err());
        bundle.prekey_signature[0] ^= 1;
        assert!(prepare(&link(address, &bundle), &dir).is_err());
        assert!(prepare("rVPN://invalid", &dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
