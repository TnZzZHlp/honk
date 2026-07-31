//! Share-link parsing: build a [`Node`] from a proxy share URI.
//!
//! Supports the common `scheme://` share-link formats (socks5, ss/ssr,
//! trojan/trojan-go, anytls, vmess, vless, hysteria2, tuic, juicity, http).
//! Shadowsocks links follow SIP002: the userinfo is either
//! `base64(method:password)` or plain `method:password` (the method itself
//! may still be base64-encoded), the whole `method:password@host:port`
//! authority may also be base64-encoded, and an optional `/?plugin=...`
//! query suffix carries the plugin name and options.
//!
//! Two schemes do not follow the URL-shaped layout and are decoded before
//! the generic URL path:
//!
//! - `vmess://<base64>` — the payload is base64 (URL-safe or standard
//!   alphabet) of a JSON object with the v2rayN field set (`add`, `port`,
//!   `id`, `scy`, `net`, `host`, `path`, `tls`, `sni`, ...).
//! - `ssr://<base64>` — the payload is base64 of
//!   `host:port:protocol:method:obfs:base64(password)/?params`, where the
//!   `obfsparam`/`protoparam`/`remarks`/`group` params are themselves
//!   URL-safe base64 without padding.
//!
//! This is the single share-link parser for the whole workspace: the dae
//! config parser and the core subscription fetcher both delegate to
//! [`Node::from_share_link`].

use std::borrow::Cow;
use std::collections::HashMap;

use base64::Engine as _;

use crate::error::ConfigError;
use crate::node::Node;
use crate::types::{NodeProtocol, parse_duration_secs};

impl Node {
    /// Parse a proxy share link (e.g. `ss://...`, `trojan://...`) into a [`Node`].
    ///
    /// A link may describe a chain (`a -> b`); only the first hop is parsed.
    pub fn from_share_link(link: &str) -> Result<Node, ConfigError> {
        let first = link.split("->").next().unwrap_or("").trim();

        // vmess:// and ssr:// carry a base64-encoded payload in place of a
        // URL-shaped authority, so they are decoded before the generic path.
        if let Some(payload) = first.strip_prefix("vmess://") {
            return parse_vmess_link(first, payload);
        }
        if let Some(payload) = first.strip_prefix("ssr://") {
            return parse_ssr_link(first, payload);
        }

        // SIP002 also allows the whole authority to be base64-encoded. Decode
        // that form before the generic URL parser sees it.
        let decoded_ss;
        let first = match first.strip_prefix("ss://") {
            Some(rest) => match decode_full_base64_ss_link(rest) {
                Some(rebuilt) => {
                    decoded_ss = rebuilt;
                    decoded_ss.as_str()
                }
                None => first,
            },
            None => first,
        };

        let (url, authority_port_hopping) = parse_url_share_link(first)?;
        let protocol = protocol_from_scheme(url.scheme())?;
        let mut node = build_url_node(&url, protocol)?;
        apply_url_credentials(&mut node, &url, protocol);
        apply_node_metadata(&mut node, &url, protocol);
        let query = collect_url_query(&url);
        apply_url_query(
            &mut node,
            protocol,
            &query,
            authority_port_hopping.as_deref(),
        );
        Ok(node)
    }
}

fn parse_url_share_link(link: &str) -> Result<(url::Url, Option<String>), ConfigError> {
    let (normalized, authority_port_hopping) = normalize_hysteria2_port_range(link);
    let url = url::Url::parse(normalized.as_ref())
        .map_err(|e| ConfigError::Parse(format!("invalid share link '{}': {}", normalized, e)))?;
    Ok((url, authority_port_hopping))
}

fn protocol_from_scheme(scheme: &str) -> Result<NodeProtocol, ConfigError> {
    match scheme {
        "socks5" | "socks4" | "socks4a" => Ok(NodeProtocol::Socks5),
        "ss" => Ok(NodeProtocol::SS),
        "ssr" => Ok(NodeProtocol::SSR),
        "trojan" => Ok(NodeProtocol::Trojan),
        // trojan-go links are their own protocol (smux-style mux); parsing
        // them as plain trojan silently produces broken nodes.
        "trojan-go" => Ok(NodeProtocol::TrojanGo),
        "anytls" => Ok(NodeProtocol::AnyTLS),
        "vmess" => Ok(NodeProtocol::VMess),
        "vless" => Ok(NodeProtocol::VLess),
        "hysteria2" | "hysteria" => Ok(NodeProtocol::Hysteria2),
        "tuic" => Ok(NodeProtocol::Tuic),
        "juicity" => Ok(NodeProtocol::Juicity),
        "http" | "https" => Ok(NodeProtocol::HTTP),
        _ => Err(ConfigError::UnknownProtocol(scheme.to_string())),
    }
}

fn build_url_node(url: &url::Url, protocol: NodeProtocol) -> Result<Node, ConfigError> {
    let host = url
        .host_str()
        .ok_or_else(|| ConfigError::Parse(format!("missing host in share link '{}'", url)))?
        .to_string();
    let port = url.port().unwrap_or(if protocol == NodeProtocol::HTTP {
        80
    } else {
        443
    });

    Ok(Node {
        id: uuid::Uuid::new_v4(),
        protocol,
        host: host.clone(),
        address: format!("{}:{}", host, port),
        port,
        ..Default::default()
    })
}

fn apply_url_credentials(node: &mut Node, url: &url::Url, protocol: NodeProtocol) {
    if protocol == NodeProtocol::SS {
        apply_ss_userinfo(node, url);
        return;
    }

    let username = if url.username().is_empty() {
        None
    } else {
        Some(percent_decode_str(url.username()))
    };
    node.username = username.clone();
    if let Some(password) = url.password() {
        node.password = Some(percent_decode_str(password));
    }

    // Trojan, Trojan-Go and AnyTLS put the authentication secret in the URI
    // username when there is no separate password component.
    if matches!(
        protocol,
        NodeProtocol::Trojan | NodeProtocol::TrojanGo | NodeProtocol::AnyTLS
    ) && node.password.is_none()
    {
        node.password = username;
    }
}

fn apply_node_metadata(node: &mut Node, url: &url::Url, protocol: NodeProtocol) {
    node.name = url
        .fragment()
        .map(percent_decode_str)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("{}-{}", url.scheme(), node.host));

    node.tls = matches!(
        protocol,
        NodeProtocol::Trojan | NodeProtocol::TrojanGo | NodeProtocol::VLess | NodeProtocol::AnyTLS
    ) || (protocol == NodeProtocol::HTTP && url.scheme() == "https");
}

fn collect_url_query(url: &url::Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

fn apply_url_query(
    node: &mut Node,
    protocol: NodeProtocol,
    query: &HashMap<String, String>,
    authority_port_hopping: Option<&str>,
) {
    apply_transport_query(node, protocol, query);
    apply_common_security_query(node, query);
    apply_plugin_query(node, protocol, query);

    match protocol {
        NodeProtocol::Hysteria2 => {
            apply_hysteria2_query(node, query, authority_port_hopping);
        }
        NodeProtocol::Tuic => apply_tuic_query(node, query),
        NodeProtocol::AnyTLS => apply_anytls_query(node, query),
        _ => {}
    }

    if matches!(
        protocol,
        NodeProtocol::Hysteria2 | NodeProtocol::Tuic | NodeProtocol::Juicity
    ) {
        apply_quic_mtu(node, query);
    }
}

fn apply_transport_query(node: &mut Node, protocol: NodeProtocol, query: &HashMap<String, String>) {
    if let Some(value) = query.get("type").or_else(|| query.get("network")) {
        node.transport = value.clone();
    }
    if let Some(value) = query.get("sni") {
        node.sni = Some(value.clone());
    }

    let mut host_consumed = false;
    if matches!(protocol, NodeProtocol::Trojan | NodeProtocol::TrojanGo) {
        match node.transport.as_str() {
            "ws" => {
                if let Some(value) = query.get("host") {
                    node.ws_host = Some(value.clone());
                    host_consumed = true;
                }
                if let Some(value) = query.get("path") {
                    node.ws_path = Some(value.clone());
                }
            }
            "grpc" => {
                if let Some(value) = query
                    .get("serviceName")
                    .or_else(|| query.get("service_name"))
                {
                    node.grpc_service = Some(value.clone());
                }
            }
            _ => {}
        }
    }

    // WS host is consumed by the transport; otherwise host is the SNI fallback.
    if node.sni.is_none()
        && !host_consumed
        && let Some(value) = query.get("host")
    {
        node.sni = Some(value.clone());
    }
}

fn apply_common_security_query(node: &mut Node, query: &HashMap<String, String>) {
    if let Some(value) = query
        .get("allowInsecure")
        .or_else(|| query.get("allow_insecure"))
        .or_else(|| query.get("insecure"))
    {
        node.skip_cert_verify = value == "1" || value.eq_ignore_ascii_case("true");
    }
    if let Some(value) = query.get("pinSHA256").or_else(|| query.get("pin_sha256")) {
        node.tls_pin_sha256 = Some(value.clone());
    }

    // Static ECH config enables ECH directly; bare `ech=1` triggers discovery.
    if let Some(value) = query.get("ech_config").or_else(|| query.get("echconfig")) {
        node.ech_enabled = true;
        node.ech_config = Some(value.clone());
    } else if let Some(value) = query.get("ech") {
        node.ech_enabled = value == "1" || value.eq_ignore_ascii_case("true");
    }
}

fn apply_plugin_query(node: &mut Node, protocol: NodeProtocol, query: &HashMap<String, String>) {
    if let Some(value) = query.get("plugin") {
        // SIP002 packs the plugin as `name;opt=k;...`; other protocols keep
        // the plugin value as-is.
        if protocol == NodeProtocol::SS {
            if let Some((name, options)) = value.split_once(';') {
                node.plugin = Some(name.to_string());
                if !options.is_empty() {
                    node.plugin_opts = Some(options.to_string());
                }
            } else {
                node.plugin = Some(value.clone());
            }
        } else {
            node.plugin = Some(value.clone());
        }
    }
    if let Some(value) = query
        .get("plugin-opts")
        .or_else(|| query.get("plugin_opts"))
    {
        node.plugin_opts = Some(value.clone());
    }
}

fn apply_hysteria2_query(
    node: &mut Node,
    query: &HashMap<String, String>,
    authority_port_hopping: Option<&str>,
) {
    // The auth secret is bare in the userinfo; expose it through both fields
    // used by the handler.
    if node.hy2_auth.is_none() {
        node.hy2_auth = node.username.clone();
    }
    if node.password.is_none() {
        node.password = node.username.clone();
    }
    if query.get("obfs").is_some_and(|value| value == "salamander")
        && let Some(value) = query.get("obfs-password").filter(|s| !s.is_empty())
    {
        node.hy2_obfs = Some(value.clone());
    }
    if let Some(value) = query.get("upmbps") {
        node.hy2_up_mbps = value.parse().ok();
    }
    if let Some(value) = query.get("downmbps") {
        node.hy2_down_mbps = value.parse().ok();
    }

    // A non-empty query mport overrides the dae authority-range form.
    if let Some(value) = query.get("mport").filter(|s| !s.is_empty()) {
        node.hy2_port_hopping = Some(value.clone());
    } else if let Some(value) = authority_port_hopping {
        node.hy2_port_hopping = Some(value.to_string());
    }
    if let Some(value) = query.get("mhop") {
        node.hy2_hop_interval = value.parse().ok();
    }
    if let Some(value) = query.get("initStreamReceiveWindow") {
        node.hy2_init_stream_recv_window = value.parse().ok();
    }
    if let Some(value) = query.get("initConnReceiveWindow") {
        node.hy2_init_conn_recv_window = value.parse().ok();
    }
    if let Some(value) = query.get("disablePathMTUDiscovery") {
        node.hy2_disable_mtu_discovery = Some(value == "1" || value.eq_ignore_ascii_case("true"));
    }
}

fn apply_quic_mtu(node: &mut Node, query: &HashMap<String, String>) {
    if let Some(value) = query.get("mtu")
        && let Ok(mtu) = value.parse::<u16>()
        && (1200..=65527).contains(&mtu)
    {
        node.quic_mtu = Some(mtu);
    }
}

fn apply_tuic_query(node: &mut Node, query: &HashMap<String, String>) {
    if let Some(value) = query.get("initStreamReceiveWindow") {
        node.tuic_init_stream_recv_window = value.parse().ok();
    }
    if let Some(value) = query.get("initConnReceiveWindow") {
        node.tuic_init_conn_recv_window = value.parse().ok();
    }
    if let Some(value) = query.get("congestion_control") {
        let value = value.trim();
        if !value.is_empty() {
            node.tuic_congestion = Some(value.to_string());
        }
    }
    if let Some(value) = query.get("alpn") {
        let value = value.trim();
        if !value.is_empty() {
            node.tuic_alpn = Some(value.to_string());
        }
    }
}

fn apply_anytls_query(node: &mut Node, query: &HashMap<String, String>) {
    node.anytls_password = node.password.clone();
    if let Some(value) = query.get("idle_session_check_interval") {
        node.anytls_idle_session_check_interval = parse_duration_secs(value);
    }
    if let Some(value) = query.get("idle_session_timeout") {
        node.anytls_idle_session_timeout = parse_duration_secs(value);
    }
    if let Some(value) = query.get("min_idle_session") {
        node.anytls_min_idle_session = value.parse::<u16>().ok().map(usize::from);
    }
}

/// Normalize dae's Hy2 authority port range into a URL-compatible port.
///
/// For example, `hysteria2://secret@[2001:db8::1]:40000-50000/` becomes
/// `hysteria2://secret@[2001:db8::1]:40000/` and returns
/// `Some("40000-50000")` for the Hy2 port-hopping field. Invalid ranges are
/// left untouched so `url::Url` still reports the malformed link.
fn normalize_hysteria2_port_range(link: &str) -> (Cow<'_, str>, Option<String>) {
    let Some(scheme_end) = link.find("://") else {
        return (Cow::Borrowed(link), None);
    };
    let scheme = &link[..scheme_end];
    if !scheme.eq_ignore_ascii_case("hysteria2") && !scheme.eq_ignore_ascii_case("hysteria") {
        return (Cow::Borrowed(link), None);
    }

    let rest = &link[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(port_separator) = authority.rfind(':') else {
        return (Cow::Borrowed(link), None);
    };
    let port_spec = &authority[port_separator + 1..];
    let Some((start, end)) = port_spec.split_once('-') else {
        return (Cow::Borrowed(link), None);
    };
    let (Ok(start_port), Ok(end_port)) = (start.parse::<u16>(), end.parse::<u16>()) else {
        return (Cow::Borrowed(link), None);
    };
    if start_port == 0 || end_port < start_port {
        return (Cow::Borrowed(link), None);
    }

    let mut normalized = String::with_capacity(link.len() - 1 - end.len());
    normalized.push_str(&link[..scheme_end + 3 + port_separator + 1]);
    normalized.push_str(&start_port.to_string());
    normalized.push_str(&rest[authority_end..]);
    (
        Cow::Owned(normalized),
        Some(format!("{start_port}-{end_port}")),
    )
}

/// Parse a `vmess://` share link: base64 of a JSON object (v2rayN schema).
fn parse_vmess_link(link: &str, payload: &str) -> Result<Node, ConfigError> {
    let raw = base64_decode_flexible(payload).ok_or_else(|| {
        ConfigError::Parse(format!(
            "invalid vmess link '{}': base64 decode failed",
            link
        ))
    })?;
    let text = String::from_utf8(raw).map_err(|_| {
        ConfigError::Parse(format!(
            "invalid vmess link '{}': payload is not UTF-8",
            link
        ))
    })?;
    let json: VmessLinkJson = serde_json::from_str(&text)
        .map_err(|e| ConfigError::Parse(format!("invalid vmess link '{}': {}", link, e)))?;
    json.into_node(link)
}

/// Field set of a base64-JSON `vmess://` share link (v2rayN schema).
///
/// `port`/`aid` are modelled as [`serde_json::Value`] because exporters
/// disagree on quoting them.
#[derive(serde::Deserialize)]
struct VmessLinkJson {
    /// Remark / display name.
    ps: Option<String>,
    /// Server host.
    add: Option<String>,
    /// Server port (string or number).
    port: Option<serde_json::Value>,
    /// User UUID.
    id: Option<String>,
    /// AlterId — accepted for compatibility; AEAD (alterId=0) is assumed.
    #[allow(dead_code)]
    aid: Option<serde_json::Value>,
    /// Cipher (`scy` in newer links, `security` in older ones).
    scy: Option<String>,
    security: Option<String>,
    /// Transport: tcp / ws / grpc / h2 / kcp.
    net: Option<String>,
    /// Transport header type; accepted for compatibility, not stored.
    #[allow(dead_code)]
    r#type: Option<String>,
    /// WS host header on `net = "ws"` links, TLS SNI elsewhere.
    host: Option<String>,
    /// WS path, or gRPC service name on `net = "grpc"` links.
    path: Option<String>,
    /// TLS flag: the exact string "tls" enables it.
    tls: Option<String>,
    /// Explicit TLS SNI (takes precedence over `host`).
    sni: Option<String>,
    /// ALPN; accepted for compatibility, not stored.
    #[allow(dead_code)]
    alpn: Option<String>,
}

impl VmessLinkJson {
    fn into_node(self, link: &str) -> Result<Node, ConfigError> {
        let host = self.add.filter(|h| !h.is_empty()).ok_or_else(|| {
            ConfigError::Parse(format!(
                "invalid vmess link '{}': missing server address",
                link
            ))
        })?;
        let port = json_port(self.port).ok_or_else(|| {
            ConfigError::Parse(format!(
                "invalid vmess link '{}': missing or bad port",
                link
            ))
        })?;
        let id = self.id.filter(|s| !s.is_empty()).ok_or_else(|| {
            ConfigError::Parse(format!("invalid vmess link '{}': missing user id", link))
        })?;

        let transport = self.net.unwrap_or_default();

        let mut node = Node {
            id: uuid::Uuid::new_v4(),
            protocol: NodeProtocol::VMess,
            host: host.clone(),
            address: format!("{}:{}", host, port),
            port,
            password: Some(id),
            encryption: self.scy.or(self.security),
            transport: transport.clone(),
            tls: self.tls.as_deref() == Some("tls"),
            name: self.ps.unwrap_or_else(|| format!("vmess-{}", host)),
            ..Default::default()
        };
        if !transport.is_empty() {
            node.network = Some(transport.clone());
        }

        // `host` is the WS host header on ws links and the TLS SNI elsewhere;
        // an explicit `sni` field wins over both.
        if let Some(v) = self.host.filter(|s| !s.is_empty()) {
            if transport == "ws" {
                node.ws_host = Some(v);
            } else {
                node.sni = Some(v);
            }
        }
        if let Some(v) = self.sni.filter(|s| !s.is_empty()) {
            node.sni = Some(v);
        }
        if let Some(v) = self.path.filter(|s| !s.is_empty()) {
            match transport.as_str() {
                "ws" => node.ws_path = Some(v),
                "grpc" => node.grpc_service = Some(v),
                _ => {}
            }
        }

        Ok(node)
    }
}

/// Extract a port from a JSON value that may be a string or a number.
fn json_port(value: Option<serde_json::Value>) -> Option<u16> {
    match value? {
        serde_json::Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Parse an `ssr://` share link.
///
/// The payload is base64 of
/// `host:port:protocol:method:obfs:base64(password)/?key=base64(value)&...`;
/// the `/?params` section is optional.
fn parse_ssr_link(link: &str, payload: &str) -> Result<Node, ConfigError> {
    let raw = base64_decode_flexible(payload).ok_or_else(|| {
        ConfigError::Parse(format!("invalid ssr link '{}': base64 decode failed", link))
    })?;
    let text = String::from_utf8(raw).map_err(|_| {
        ConfigError::Parse(format!("invalid ssr link '{}': payload is not UTF-8", link))
    })?;

    let (main, query) = match text.split_once("/?") {
        Some((m, q)) => (m, Some(q)),
        None => (text.trim_end_matches('/'), None),
    };

    // Peel the five right-most fields; the remainder is the host (which may
    // itself contain ':' for bracketed IPv6 literals).
    let mut fields = main.rsplitn(6, ':');
    let password_b64 = fields.next().unwrap_or("");
    let obfs = fields.next().unwrap_or("");
    let method = fields.next().unwrap_or("");
    let ssr_protocol = fields.next().unwrap_or("");
    let port_str = fields.next().unwrap_or("");
    let host = fields.next().unwrap_or("");

    if host.is_empty() || obfs.is_empty() || method.is_empty() || ssr_protocol.is_empty() {
        return Err(ConfigError::Parse(format!(
            "invalid ssr link '{}': expected host:port:protocol:method:obfs:password",
            link
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        ConfigError::Parse(format!(
            "invalid ssr link '{}': bad port '{}'",
            link, port_str
        ))
    })?;
    let password = base64_decode_flexible(password_b64)
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| {
            ConfigError::Parse(format!("invalid ssr link '{}': bad password field", link))
        })?;

    // Query parameters are URL-safe base64 without padding.
    let mut remarks = None;
    let mut obfs_param = None;
    let mut proto_param = None;
    if let Some(query) = query {
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            let decoded = base64_decode_flexible(value).and_then(|b| String::from_utf8(b).ok());
            match key {
                "remarks" => remarks = decoded,
                "obfsparam" => obfs_param = decoded,
                "protoparam" => proto_param = decoded,
                _ => {} // `group` and friends are accepted but not stored
            }
        }
    }

    let mut node = Node {
        id: uuid::Uuid::new_v4(),
        protocol: NodeProtocol::SSR,
        host: host.to_string(),
        address: format!("{}:{}", host, port),
        port,
        encryption: Some(method.to_string()),
        password: Some(password),
        // The SSR handler detects both the protocol and the obfs plugin by
        // substring-matching `node.plugin`; carry both names there.
        plugin: Some(format!("{};{}", ssr_protocol, obfs)),
        name: remarks.unwrap_or_else(|| format!("ssr-{}", host)),
        ..Default::default()
    };

    // Surface the decoded plugin parameters as `k=v;...` pairs, the format
    // `SsrObfs::parse_opts` understands.
    let mut opts = Vec::new();
    if let Some(v) = obfs_param.filter(|s| !s.is_empty()) {
        opts.push(format!("obfsparam={}", v));
    }
    if let Some(v) = proto_param.filter(|s| !s.is_empty()) {
        opts.push(format!("protoparam={}", v));
    }
    if !opts.is_empty() {
        node.plugin_opts = Some(opts.join(";"));
    }

    Ok(node)
}

/// Apply SIP002 userinfo decoding for Shadowsocks links.
///
/// The userinfo is `base64(method:password)` or plain `method:password`; the
/// decoded method lands in `encryption` and the password in `password`.
/// Note: the `url` crate percent-encodes `=` in userinfo, so the raw parts
/// are percent-decoded before any base64 decoding happens.
fn apply_ss_userinfo(node: &mut Node, url: &url::Url) {
    let userinfo = match url.password() {
        Some(pw) => format!(
            "{}:{}",
            percent_decode_str(url.username()),
            percent_decode_str(pw)
        ),
        None => percent_decode_str(url.username()),
    };
    if userinfo.is_empty() {
        return;
    }

    match decode_ss_userinfo(&userinfo) {
        Some((method, password)) => {
            node.encryption = Some(method);
            node.password = Some(password);
        }
        None => {
            // Unrecognized userinfo: keep it as the password so nothing is lost.
            node.password = Some(userinfo);
        }
    }
}

/// Decode a SIP002 userinfo string into `(method, password)`.
fn decode_ss_userinfo(userinfo: &str) -> Option<(String, String)> {
    if let Some((method, password)) = userinfo.split_once(':') {
        return Some((decode_ss_method(method), password.to_string()));
    }
    // Whole userinfo is base64(method:password).
    let decoded = base64_decode_flexible(userinfo)?;
    let text = String::from_utf8(decoded).ok()?;
    let (method, password) = text.split_once(':')?;
    Some((decode_ss_method(method), password.to_string()))
}

/// Decode a possibly base64-encoded cipher name.
///
/// Plain cipher names are returned unchanged; values that are not plausible
/// cipher names are base64-decoded when the result looks like one.
fn decode_ss_method(method: &str) -> String {
    if looks_like_cipher(method) {
        return method.to_string();
    }
    if let Some(decoded) = base64_decode_flexible(method)
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| looks_like_cipher(s))
    {
        return decoded;
    }
    method.to_string()
}

/// Heuristic: does this string look like a Shadowsocks cipher name?
fn looks_like_cipher(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && (s.contains('-') || matches!(s, "salsa20" | "chacha20" | "rc4"))
}

/// Decode the SIP002 full-base64 form `ss://base64(method:password@host:port)`,
/// keeping any `?query` / `#fragment` suffix, and return the rebuilt link.
/// Returns `None` for the (more common) forms that already carry an `@`.
fn decode_full_base64_ss_link(rest: &str) -> Option<String> {
    let end = rest.find(['?', '#', '/']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let text = String::from_utf8(base64_decode_flexible(authority)?).ok()?;
    if !text.contains('@') {
        return None;
    }
    Some(format!("ss://{}{}", text, &rest[end..]))
}

/// Base64-decode tolerantly: URL-safe without padding first, then the other
/// common alphabets/padding combinations.
fn base64_decode_flexible(input: &str) -> Option<Vec<u8>> {
    let input = input.trim();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(input))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(input))
        .ok()
}

/// Percent-decode a string into bytes, then lossily into UTF-8.
fn percent_decode_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(decoded) = hex_to_byte(bytes[i + 1], bytes[i + 2])
        {
            out.push(decoded);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_to_byte(h: u8, l: u8) -> Result<u8, ()> {
    fn hex_val(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let hi = hex_val(h).ok_or(())?;
    let lo = hex_val(l).ok_or(())?;
    Ok(hi << 4 | lo)
}
