use super::*;
use quick_xml::{events::Event, Reader};
use std::collections::{BTreeMap, BTreeSet};

fn invalid() -> NvHttpError {
    NvHttpError::InvalidXml("invalid response structure or field".into())
}

type Fields = BTreeMap<String, Zeroizing<String>>;

fn valid_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\x20'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

/// One bounded reader for all replies. Only direct scalar children of root
/// (or root/App) are authoritative. Unknown display-mode subtrees are skipped.
fn parse(xml: &[u8], path: &str, tags: &[&str]) -> Result<Vec<Fields>, NvHttpError> {
    if xml.len() > MAX_XML_BODY_BYTES {
        return Err(NvHttpError::XmlTooLarge(xml.len()));
    }
    let text = std::str::from_utf8(xml).map_err(|_| invalid())?;
    if !text.chars().all(valid_char) {
        return Err(invalid());
    }
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let apps = path == "/applist";
    let mut rows = Vec::new();
    let mut depth = 0usize;
    let mut seen_root = false;
    let mut declaration = false;
    let mut field = None;
    let mut buf = Zeroizing::new(String::new());
    loop {
        match reader.read_event().map_err(|_| invalid())? {
            Event::Start(e) => {
                let name = e.name();
                let name = std::str::from_utf8(name.as_ref()).map_err(|_| invalid())?;
                if depth >= 32 || field.is_some() {
                    return Err(invalid());
                }
                let mut status = None;
                for attr in e.attributes() {
                    let attr = attr.map_err(|_| invalid())?;
                    let val = attr
                        .decode_and_unescape_value(reader.decoder())
                        .map_err(|_| invalid())?;
                    if depth == 0 && attr.key.as_ref() == b"status_code" {
                        if val.len() != 3 || !val.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(invalid());
                        }
                        status = Some(val.parse::<u16>().map_err(|_| invalid())?);
                    }
                }
                if depth == 0 {
                    if name != "root" || seen_root {
                        return Err(invalid());
                    }
                    seen_root = true;
                    check_http_status(path, status.ok_or_else(invalid)?)?;
                    if !apps {
                        rows.push(Fields::new());
                    }
                } else if name == "root" {
                    return Err(invalid());
                } else if apps && name == "App" {
                    if depth != 1 {
                        return Err(invalid());
                    }
                    rows.push(Fields::new());
                } else if tags.contains(&name) {
                    if depth != 1 + usize::from(apps) {
                        return Err(invalid());
                    }
                    field = Some(name.to_owned());
                } else if apps && depth == 1 {
                    return Err(invalid());
                }
                depth += 1;
            }
            Event::Text(e) if field.is_some() => {
                let piece = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&piece);
            }
            Event::CData(e) if field.is_some() => {
                let piece = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&piece);
            }
            Event::GeneralRef(e) if field.is_some() => {
                let name = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                let decoded = quick_xml::escape::unescape(&format!("&{name};"))
                    .map_err(|_| invalid())?
                    .into_owned();
                if !decoded.chars().all(valid_char) {
                    return Err(invalid());
                }
                buf.push_str(&decoded);
            }
            Event::End(_) => {
                if let Some(key) = field.take() {
                    let row = rows.last_mut().ok_or_else(invalid)?;
                    if row.insert(key, std::mem::take(&mut buf)).is_some() {
                        return Err(invalid());
                    }
                }
                depth = depth.checked_sub(1).ok_or_else(invalid)?;
            }
            Event::Text(t)
                if depth > 1 + usize::from(apps)
                    || t.as_ref().iter().all(u8::is_ascii_whitespace) => {}
            Event::Comment(_) => {}
            Event::Decl(_) if !seen_root && !declaration => declaration = true,
            Event::Eof if seen_root && depth == 0 => return Ok(rows),
            _ => return Err(invalid()),
        }
    }
}

fn required<'a>(row: &'a Fields, key: &str) -> Result<&'a str, NvHttpError> {
    row.get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)
}

fn number<T: std::str::FromStr>(row: &Fields, key: &str) -> Result<T, NvHttpError> {
    let s = required(row, key)?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    s.parse().map_err(|_| invalid())
}

fn flag(s: &str) -> Result<bool, NvHttpError> {
    match s.trim() {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(invalid()),
    }
}

pub fn parse_server_info(xml: &[u8]) -> Result<ServerInfo, NvHttpError> {
    let rows = parse(
        xml,
        "/serverinfo",
        &[
            "uniqueid",
            "appversion",
            "GfeVersion",
            "HttpsPort",
            "PairStatus",
            "ServerCodecModeSupport",
            "currentgame",
            "HdrDisplayActive",
            "HDRDisplayActive",
            "hostname",
        ],
    )?;
    let row = &rows[0];
    let https_port = number(row, "HttpsPort")?;
    if https_port == 0 {
        return Err(invalid());
    }
    let hdr_display_active = match (row.get("HdrDisplayActive"), row.get("HDRDisplayActive")) {
        (Some(v), None) | (None, Some(v)) => flag(v).ok(),
        (None, None) => None,
        _ => return Err(invalid()),
    };
    Ok(ServerInfo {
        status_code: 200,
        https_port,
        hdr_display_active,
        unique_id: required(row, "uniqueid")?.into(),
        app_version: required(row, "appversion")?.into(),
        gfe_version: row
            .get("GfeVersion")
            .map(|v| v.trim().into())
            .unwrap_or_default(),
        hostname: row
            .get("hostname")
            .map(|v| v.trim().into())
            .unwrap_or_default(),
        pair_status: flag(required(row, "PairStatus")?)?,
        server_codec_mode_support: number(row, "ServerCodecModeSupport")?,
        current_game: number(row, "currentgame")?,
    })
}

pub fn parse_app_list(xml: &[u8]) -> Result<Vec<RemoteApp>, NvHttpError> {
    let mut ids = BTreeSet::new();
    parse(xml, "/applist", &["ID", "AppTitle", "IsHdrSupported"])?
        .into_iter()
        .map(|row| {
            let id = number(&row, "ID")?;
            if id == 0 || !ids.insert(id) {
                return Err(invalid());
            }
            Ok(RemoteApp {
                id,
                title: required(&row, "AppTitle")?.to_owned(),
                is_hdr_supported: row
                    .get("IsHdrSupported")
                    .map(|s| flag(s))
                    .transpose()?
                    .unwrap_or(false),
            })
        })
        .collect()
}

/// The returned URL is untrusted until validate_session_url succeeds.
pub fn parse_launch_response(xml: &[u8]) -> Result<LaunchResponse, NvHttpError> {
    let rows = parse(xml, "/launch", &["gamesession", "resume", "sessionUrl0"])?;
    let row = &rows[0];
    let game_session = match (row.get("gamesession"), row.get("resume")) {
        (Some(v), None) | (None, Some(v)) => flag(v)?,
        _ => return Err(invalid()),
    };
    let session_url0 = row
        .get("sessionUrl0")
        .map(|s| s.to_string())
        .unwrap_or_default();
    let status_code = 200;
    if !game_session {
        return Err(NvHttpError::BusyOrRejected(
            "host did not confirm gamesession/resume=1".into(),
        ));
    }
    if session_url0.is_empty() {
        return Err(NvHttpError::InvalidXml(
            "launch/resume missing sessionUrl0".into(),
        ));
    }
    Ok(LaunchResponse {
        status_code,
        session_url0,
        game_session,
    })
}

pub fn parse_authorized_launch(
    xml: &[u8],
    host: &str,
    port: u16,
) -> Result<LaunchResponse, NvHttpError> {
    let mut response = parse_launch_response(xml)?;
    response.session_url0 = validate_session_url(&response.session_url0, host, port)?;
    Ok(response)
}

/// The expected stage is supplied by the caller. A bare paired=1 cannot
/// substitute for a certificate, challenge response or pairing secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairStage {
    ServerCert,
    ChallengeResponse,
    PairingSecret,
    Confirmation,
}

pub fn parse_pair_response(
    xml: &[u8],
    stage: PairStage,
) -> Result<Zeroizing<Vec<u8>>, NvHttpError> {
    let rows = parse(
        xml,
        "/pair",
        &["paired", "plaincert", "challengeresponse", "pairingsecret"],
    )?;
    let row = &rows[0];
    if !flag(required(row, "paired")?)? {
        return Err(NvHttpError::BusyOrRejected("pair rejected".into()));
    }
    let key = match stage {
        PairStage::ServerCert => "plaincert",
        PairStage::ChallengeResponse => "challengeresponse",
        PairStage::PairingSecret => "pairingsecret",
        PairStage::Confirmation if row.len() == 1 => return Ok(Zeroizing::default()),
        _ => return Err(invalid()),
    };
    if row.len() != 2 {
        return Err(invalid());
    }
    let value = Zeroizing::new(hex::decode(required(row, key)?).map_err(|_| invalid())?);
    match stage {
        PairStage::ServerCert if !value.contains(&0) => Ok(value),
        PairStage::ChallengeResponse if value.len() >= 48 && value.len() % 16 == 0 => Ok(value),
        PairStage::PairingSecret if value.len() > 16 => Ok(value),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_malformed_ambiguous_and_oversize_xml() {
        for body in [
            "<gamesession>1</gamesession><gamesession>0</gamesession>",
            "<gamesession>1</gamesession><resume>1</resume>",
            "<x><resume>1</resume></x>",
            "<resume>1</resume></root><root>",
            "<resume>1</resume><x>",
            "<resume>1&bogus;</resume>",
            "<resume>1&#0;</resume>",
        ] {
            let xml =
                format!(r#"<root status_code="200"><sessionUrl0>x</sessionUrl0>{body}</root>"#);
            assert!(parse_launch_response(xml.as_bytes()).is_err(), "{body}");
        }
        assert!(
            parse_app_list(br#"<root status_code="200"><App><ID>42</ID></App></root>"#).is_err()
        );
        assert!(parse_app_list(br#"<root status_code="200" status_code="200"/>"#).is_err());
        assert!(parse_app_list(&vec![0; MAX_XML_BODY_BYTES + 1]).is_err());
        assert!(parse_app_list(br#"<!DOCTYPE root><root status_code="200"/>"#).is_err());
    }

    #[test]
    fn app_extensions_do_not_override_real_id() {
        let app=br#"<root status_code="200"><App><ID>123</ID><AppTitle>A</AppTitle><Extra>text</Extra></App></root>"#;
        assert_eq!(parse_app_list(app).unwrap()[0].id, 123);
        let nested=br#"<root status_code="200"><App><ID>123</ID><AppTitle>A</AppTitle><Extra><ID>456</ID></Extra></App></root>"#;
        assert!(parse_app_list(nested).is_err());
    }

    #[test]
    fn pair_fields_are_stage_specific() {
        let xml =
            br#"<root status_code="200"><paired>1</paired><plaincert>4142</plaincert></root>"#;
        assert_eq!(
            &**parse_pair_response(xml, PairStage::ServerCert).unwrap(),
            b"AB"
        );
        assert!(parse_pair_response(xml, PairStage::Confirmation).is_err());
        assert!(parse_pair_response(xml, PairStage::PairingSecret).is_err());
        assert!(matches!(
            parse_pair_response(br#"<root status_code="409"/>"#, PairStage::ServerCert),
            Err(NvHttpError::HttpStatus { status: 409, .. })
        ));
    }

    #[test]
    fn resume_validates_endpoint() {
        let xml=br#"<root status_code="200"><resume>1</resume><sessionUrl0>rtspenc://[0::1]:42/</sessionUrl0></root>"#;
        assert_eq!(
            parse_authorized_launch(xml, "::1", 42)
                .unwrap()
                .session_url0,
            "rtspenc://[::1]:42"
        );
        assert!(parse_authorized_launch(xml, "::1", 43).is_err());
    }
}
