//! Wire-level NVHTTP. The caller owns pinned transport and must disable HTTP redirects.
use crate::session::{StreamPolicy, StreamRouteKind};
use rand::RngCore;
use std::{fmt, net::IpAddr};
use zeroize::{Zeroize, Zeroizing};

mod xml;
pub use xml::*;

pub const MAX_XML_BODY_BYTES: usize = 1024 * 1024;
/// Maximum HTTP header block size (32 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NvHttpError {
    InvalidPath(String),
    RedirectRejected {
        status: u16,
        location: Option<String>,
    },
    HttpStatus {
        status: u16,
        path: String,
    },
    XmlTooLarge(usize),
    InvalidXml(String),
    TlsPinMismatch,
    TlsError(String),
    Io(String),
    PairingFailed(i32),
    IncorrectPin,
    ServerIdMismatch,
    PlaintextSessionRejected(String),
    SessionUrlMismatch {
        expected: String,
        actual: String,
    },
    BusyOrRejected(String),
    EntropyUnavailable,
}

impl fmt::Display for NvHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NvHttpError {}

/// Fresh per-launch random AES-128 remote input / RTSP encryption keys.
#[derive(Clone)]
pub struct SessionKeys {
    pub rikey: [u8; 16],
    pub rikeyid: u32,
}

impl Zeroize for SessionKeys {
    fn zeroize(&mut self) {
        self.rikey.zeroize();
        self.rikeyid.zeroize();
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl SessionKeys {
    pub fn generate_random() -> Result<Self, NvHttpError> {
        let mut keys = Self::from_parts([0; 16], 0);
        let mut id_bytes = Zeroizing::new([0; 4]);
        let mut rng = rand::rngs::OsRng;
        rng.try_fill_bytes(&mut keys.rikey)
            .map_err(|_| NvHttpError::EntropyUnavailable)?;
        rng.try_fill_bytes(&mut *id_bytes)
            .map_err(|_| NvHttpError::EntropyUnavailable)?;
        keys.rikeyid = u32::from_be_bytes(*id_bytes);
        Ok(keys)
    }

    pub fn from_parts(rikey: [u8; 16], rikeyid: u32) -> Self {
        Self { rikey, rikeyid }
    }

    /// Hex-encoded uppercase 16-byte `rikey` for NVHTTP `/launch` & `/resume`.
    pub fn rikey_hex(&self) -> Zeroizing<String> {
        let mut out = String::with_capacity(32);
        for b in self.rikey {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02X}");
        }
        Zeroizing::new(out)
    }

    /// 16-byte IV with big-endian `rikeyid` in bytes `0..4` and zeros in `4..16`.
    pub fn aes_iv(&self) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&self.rikeyid.to_be_bytes());
        iv
    }
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("rikey", &"<redacted>")
            .field("rikeyid", &"<redacted>")
            .finish()
    }
}
/// Parsed `/serverinfo` XML payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub hdr_display_active: Option<bool>,
    pub status_code: u16,
    pub unique_id: String,
    pub app_version: String,
    pub gfe_version: String,
    pub https_port: u16,
    pub pair_status: bool,
    pub server_codec_mode_support: u32,
    pub current_game: u32,
    pub hostname: String,
}

/// Parsed application entry from `/applist` preserving real host `id` (P-M01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteApp {
    pub id: u32,
    pub title: String,
    pub is_hdr_supported: bool,
}

/// Selects a `RemoteApp` preserving its real `RemoteApp.id` instead of discarding IDs (P-M01).
pub fn select_remote_app<'a>(
    apps: &'a [RemoteApp],
    explicit_title: Option<&str>,
    prefer_virtual: bool,
) -> Option<&'a RemoteApp> {
    if let Some(found) = explicit_title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|req| {
            apps.iter()
                .find(|a| a.title.trim().eq_ignore_ascii_case(req))
        })
    {
        return Some(found);
    }
    let order: [&str; 3] = if prefer_virtual {
        ["Virtual Desktop", "Virtual Display", "Desktop"]
    } else {
        ["Desktop", "Virtual Desktop", "Virtual Display"]
    };
    for candidate in order {
        if let Some(found) = apps
            .iter()
            .find(|a| a.title.trim().eq_ignore_ascii_case(candidate))
        {
            return Some(found);
        }
    }
    apps.first()
}

/// Parsed `/launch` or `/resume` XML response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchResponse {
    pub status_code: u16,
    pub session_url0: String,
    pub game_session: bool,
}

/// Launch / resume request configuration.
#[derive(Debug, Clone)]
pub struct LaunchParams {
    pub app_id: u32,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub audio_on_host: bool,
    pub surround_audio_info: u32,
    pub sops: bool,
    pub gamepad_mask: u16,
    pub resume: bool,
}

impl Default for LaunchParams {
    fn default() -> Self {
        Self {
            app_id: 1,
            width: 1920,
            height: 1080,
            fps: 60,
            audio_on_host: false,
            surround_audio_info: 0x0003_0002, // stereo (mask 0x3 << 16 | 2)
            sops: false,
            gamepad_mask: 0,
            resume: false,
        }
    }
}

/// Structured, canonicalized `rtspenc://` endpoint guaranteed to parse identically in Rust and C (P-H02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRtspUrl {
    pub ip: Option<IpAddr>,
    pub host: String,
    pub port: u16,
}

impl CanonicalRtspUrl {
    /// Emits the single canonical `rtspenc://` URL string with ZERO path/query/userinfo smuggling.
    pub fn to_canonical_url(&self) -> String {
        match self.ip {
            Some(IpAddr::V6(v6)) => format!("rtspenc://[{v6}]:{}", self.port),
            Some(IpAddr::V4(v4)) => format!("rtspenc://{v4}:{}", self.port),
            None => format!("rtspenc://{}:{}", self.host, self.port),
        }
    }
}

impl fmt::Display for CanonicalRtspUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_url())
    }
}

/// Validates a relative NVHTTP path/query against traversal, scheme injection, and CRLF smuggling.
pub fn validate_relative_target(path: &str, query: &str) -> Result<Zeroizing<String>, NvHttpError> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(NvHttpError::InvalidPath(format!(
            "path must be single-leading-slash relative: {path}"
        )));
    }
    if path.contains("..")
        || path.contains("://")
        || path.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        || query.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(NvHttpError::InvalidPath(
            "forbidden characters or traversal in path/query".into(),
        ));
    }
    if query.is_empty() {
        Ok(Zeroizing::new(path.to_owned()))
    } else {
        Ok(Zeroizing::new(format!("{path}?{query}")))
    }
}

/// Builds the `/launch` or `/resume` query string, always preserving `localAudioPlayMode` and
/// verbatim `LiGetLaunchUrlQueryParameters()` (`&corever=1`).
pub fn build_launch_query(
    params: &LaunchParams,
    unique_id: &str,
    keys: &SessionKeys,
) -> Zeroizing<String> {
    let rikey_hex = keys.rikey_hex();
    let local_audio = u8::from(params.audio_on_host);
    let sops = u8::from(params.sops);
    let suffix = "&corever=1";
    let unique_id: String = url::form_urlencoded::byte_serialize(unique_id.as_bytes()).collect();
    Zeroizing::new(format!(
        "uniqueid={unique_id}&appid={}&mode={}x{}x{}&additionalStates=1&sops={sops}&rikey={}&rikeyid={}&localAudioPlayMode={local_audio}&surroundAudioInfo={}&gcmap={}{suffix}",
        params.app_id,
        params.width,
        params.height,
        params.fps,
        *rikey_hex,
        keys.rikeyid,
        params.surround_audio_info,
        params.gamepad_mask,
    ))
}

/// Parses and canonicalizes `sessionUrl0` returned by `/launch` or `/resume` (P-H02):
/// - MUST use `rtspenc://` (no silent plaintext `rtsp://` downgrade).
/// - Rejects userinfo (`@`), query (`?`), fragment (`#`), control chars, and path/port smuggling
///   such as `rtspenc://127.0.0.1:48010/foo:9999` where C `strrchr(':')` would pick port 9999!
/// - Parses into structured `IpAddr` + `u16` port and reconstructs a single canonical URL.
pub fn parse_and_canonicalize_session_url(
    session_url0: &str,
    expected_host: &str,
    expected_rtsp_port: u16,
) -> Result<CanonicalRtspUrl, NvHttpError> {
    let trimmed = session_url0;
    if trimmed.starts_with("rtsp://") || !trimmed.starts_with("rtspenc://") {
        return Err(NvHttpError::PlaintextSessionRejected("<redacted>".into()));
    }
    let expected_norm = expected_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(expected_host);
    let mismatch = || NvHttpError::SessionUrlMismatch {
        expected: format!("{expected_norm}:{expected_rtsp_port}"),
        actual: "<redacted>".into(),
    };

    let rest = &trimmed["rtspenc://".len()..];
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b <= 0x20 || matches!(b, b'@' | b'?' | b'#' | b'\\'))
    {
        return Err(mismatch());
    }
    // Only allow bare authority or authority with a single trailing '/'.
    let authority = match rest.find('/') {
        None => rest,
        Some(idx) if idx + 1 == rest.len() => &rest[..idx],
        Some(_) => return Err(mismatch()),
    };

    let (host_str, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(mismatch)?;
        let h = &after_open[..close];
        let tail = &after_open[close + 1..];
        let p = tail.strip_prefix(':').ok_or_else(mismatch)?;
        (h, p)
    } else {
        // IPv4 or hostname must have exactly one ':' separating host and port.
        let (h, p) = authority.split_once(':').ok_or_else(mismatch)?;
        if p.contains(':') {
            return Err(mismatch());
        }
        (h, p)
    };

    if (authority.starts_with('[') || expected_host.starts_with('['))
        && host_str.parse::<std::net::Ipv6Addr>().is_err()
    {
        return Err(mismatch());
    }
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(mismatch());
    }
    let port: u16 = port_str.parse().map_err(|_| mismatch())?;
    if port == 0 || port != expected_rtsp_port {
        return Err(mismatch());
    }

    if let Ok(expected_ip) = expected_norm.parse::<IpAddr>() {
        let actual_ip = host_str.parse::<IpAddr>().map_err(|_| mismatch())?;
        if actual_ip != expected_ip {
            return Err(mismatch());
        }
        return Ok(CanonicalRtspUrl {
            ip: Some(actual_ip),
            host: actual_ip.to_string(),
            port,
        });
    }

    if host_str.is_empty()
        || !host_str
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || !host_str.eq_ignore_ascii_case(expected_norm)
    {
        return Err(mismatch());
    }
    Ok(CanonicalRtspUrl {
        ip: None,
        host: host_str.to_ascii_lowercase(),
        port,
    })
}

/// Validates and returns the single reconstructed canonical `rtspenc://` URL string (P-H02).
pub fn validate_session_url(
    session_url0: &str,
    expected_host: &str,
    expected_rtsp_port: u16,
) -> Result<String, NvHttpError> {
    parse_and_canonicalize_session_url(session_url0, expected_host, expected_rtsp_port)
        .map(|u| u.to_canonical_url())
}

impl ServerInfo {
    pub fn host_hdr_display_active(&self) -> Option<bool> {
        self.hdr_display_active
    }
}

/// Apply to the original HTTP response before consuming XML.
pub fn check_http_status(path: &str, status: u16) -> Result<(), NvHttpError> {
    match status {
        200 => Ok(()),
        300..=399 => Err(NvHttpError::RedirectRejected {
            status,
            location: None,
        }),
        _ => Err(NvHttpError::HttpStatus {
            status,
            path: path.into(),
        }),
    }
}

/// Each build (including resume and retry) owns new secrets. Do not log the target.
pub struct LaunchQueryBuilder<'a> {
    pub params: LaunchParams,
    pub unique_id: &'a str,
    pub route: StreamRouteKind,
}

pub struct LaunchQuery {
    pub path: &'static str,
    pub query: Zeroizing<String>,
    pub keys: SessionKeys,
    pub policy: StreamPolicy,
}

impl<'a> LaunchQueryBuilder<'a> {
    pub fn new(params: LaunchParams, unique_id: &'a str, route: StreamRouteKind) -> Self {
        Self {
            params,
            unique_id,
            route,
        }
    }

    pub fn build(&self) -> Result<LaunchQuery, NvHttpError> {
        if self.unique_id.trim().is_empty()
            || self.params.width == 0
            || self.params.height == 0
            || self.params.fps == 0
            || (!self.params.resume && self.params.app_id == 0)
        {
            return Err(NvHttpError::InvalidPath("missing launch parameters".into()));
        }
        let keys = SessionKeys::generate_random()?;
        Ok(LaunchQuery {
            path: if self.params.resume {
                "/resume"
            } else {
                "/launch"
            },
            query: build_launch_query(&self.params, self.unique_id, &keys),
            keys,
            policy: self.route.policy(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_query_and_canonical_session_url_validation() {
        let keys = SessionKeys::from_parts([0xAB; 16], 0x1122_3344);
        assert_eq!(keys.aes_iv()[..4], [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(keys.aes_iv()[4..], [0u8; 12]);
        assert!(!format!("{keys:?}").contains("ABAB"));

        let q = build_launch_query(
            &LaunchParams {
                audio_on_host: true,
                width: 2560,
                height: 1440,
                fps: 144,
                ..Default::default()
            },
            "0123456789abcdef",
            &keys,
        );
        assert!(q.contains("mode=2560x1440x144"));
        assert!(q.contains("localAudioPlayMode=1"));
        assert!(q.ends_with("&corever=1"));

        // P-H02: Canonical IPv4/IPv6 reconstruction and rejection of port-smuggling URLs!
        assert_eq!(
            validate_session_url("rtspenc://127.0.0.1:48010/", "127.0.0.1", 48010).unwrap(),
            "rtspenc://127.0.0.1:48010"
        );
        assert_eq!(
            validate_session_url("rtspenc://[0:0::1]:48010", "::1", 48010).unwrap(),
            "rtspenc://[::1]:48010"
        );
        assert!(matches!(
            validate_session_url("rtspenc://127.0.0.1:48010/smuggle:9999", "127.0.0.1", 48010),
            Err(NvHttpError::SessionUrlMismatch { .. })
        ));
        assert!(matches!(
            validate_session_url("rtspenc://user@127.0.0.1:48010", "127.0.0.1", 48010),
            Err(NvHttpError::SessionUrlMismatch { .. })
        ));
        assert!(matches!(
            validate_session_url("rtsp://127.0.0.1:48010", "127.0.0.1", 48010),
            Err(NvHttpError::PlaintextSessionRejected(_))
        ));
        assert!(matches!(
            validate_session_url("rtspenc://10.0.0.9:48010", "127.0.0.1", 48010),
            Err(NvHttpError::SessionUrlMismatch { .. })
        ));
        assert!(matches!(
            validate_session_url("rtspenc://127.0.0.1:48099", "127.0.0.1", 48010),
            Err(NvHttpError::SessionUrlMismatch { .. })
        ));
    }

    #[test]

    fn strict_xml_and_entity_accumulation() {
        // P-M04: Missing required /serverinfo fields & gamesession=0 launch MUST fail!
        let missing_fields = b"<root status_code=\"200\"><uniqueid>A</uniqueid><appversion>7.1.431.-1</appversion></root>";
        assert!(parse_server_info(missing_fields).is_err());
        let bad_launch = b"<root status_code=\"200\"><gamesession>0</gamesession><sessionUrl0>rtspenc://127.0.0.1:48010</sessionUrl0></root>";
        assert!(matches!(
            parse_launch_response(bad_launch),
            Err(NvHttpError::BusyOrRejected(_))
        ));

        // P-M05: Entities + CDATA in AppTitle accumulate cleanly!
        let xml = b"<root status_code=\"200\"><App><ID>100</ID><AppTitle>Tom &amp; Jerry &lt;4K&gt; <![CDATA[[HDR]]]></AppTitle><IsHdrSupported>1</IsHdrSupported></App></root>";
        let apps = parse_app_list(xml).unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].id, 100);
        assert_eq!(apps[0].title, "Tom & Jerry <4K> [HDR]");

        // P-M01: select_remote_app preserves real RemoteApp.id!
        let chosen = select_remote_app(&apps, Some("Tom & Jerry <4K> [HDR]"), false).unwrap();
        assert_eq!(chosen.id, 100);
    }

    #[test]
    fn c2_14_server_display_state_is_optional_and_conservative() {
        for (tag, expected) in [
            ("", None),
            ("<HdrDisplayActive>0</HdrDisplayActive>", Some(false)),
            ("<HdrDisplayActive>1</HdrDisplayActive>", Some(true)),
            ("<HdrDisplayActive>unknown</HdrDisplayActive>", None),
        ] {
            let xml = format!(
                r#"<root status_code="200"><uniqueid>A</uniqueid><appversion>7.1</appversion><HttpsPort>47984</HttpsPort><PairStatus>1</PairStatus><ServerCodecModeSupport>769</ServerCodecModeSupport><currentgame>0</currentgame>{tag}</root>"#
            );
            assert_eq!(
                parse_server_info(xml.as_bytes())
                    .unwrap()
                    .hdr_display_active,
                expected
            );
        }
    }

    #[test]
    fn fresh_launch_resume_and_mask() {
        let mut b = LaunchQueryBuilder::new(
            LaunchParams::default(),
            "a&gcmap=1",
            StreamRouteKind::DirectP2p,
        );
        let a = b.build().unwrap();
        assert_eq!(a.path, "/launch");
        assert!(a.query.ends_with("&gcmap=0&corever=1"));
        assert_eq!(a.query.matches("&gcmap=").count(), 1);
        b.params.resume = true;
        b.params.gamepad_mask = 0x000a;
        let c = b.build().unwrap();
        assert_eq!(c.path, "/resume");
        assert!(c.query.ends_with("&gcmap=10&corever=1"));
        assert_ne!(a.keys.rikey, c.keys.rikey);
        assert_ne!(a.keys.aes_iv(), c.keys.aes_iv());
        assert_eq!(c.policy, StreamRouteKind::DirectP2p.policy());
    }

    #[test]
    fn authority_is_exact_and_redirects_fail_closed() {
        assert!(validate_session_url("rtspenc://[::1]:9", "[::1]", 9).is_ok());
        assert!(validate_session_url("rtspenc://host:0", "host", 0).is_err());
        for host in [
            "host:9?x",
            "host:9#",
            "host:9//",
            "host:9\r",
            "[host]:9",
            "host:09/x",
            "host.evil:9",
            "host:9:9",
            "u@host:9",
        ] {
            assert!(validate_session_url(&format!("rtspenc://{host}"), "host", 9).is_err());
        }
        assert!(matches!(
            check_http_status("/launch", 307),
            Err(NvHttpError::RedirectRejected { .. })
        ));
    }
}
