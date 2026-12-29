//! Local Windows power/sleep policy inspection and mutation via `powercfg.exe`.
#[cfg(not(windows))]
use anyhow::bail;
use anyhow::{ensure, Result};
use moondrop_core::protocol::{DevicePowerPolicy, LidCloseAction};
use std::time::Duration;
use tokio::time::timeout;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn parse_hex_u32(line: &str) -> Option<u32> {
    let idx = line.find("0x").or_else(|| line.find("0X"))?;
    let hex = line[idx + 2..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect::<String>();
    u32::from_str_radix(&hex, 16).ok()
}

/// Parses `powercfg /q ...` stdout for both English and Simplified/Traditional Chinese Windows.
pub(crate) fn parse_powercfg_ac_dc(output: &str) -> Option<(u32, u32)> {
    let mut ac = None;
    let mut dc = None;
    for raw in output.lines() {
        let line = raw.trim();
        let lower = line.to_ascii_lowercase();
        let is_ac = lower.contains("current ac power setting index")
            || line.contains("当前交流电源设置索引")
            || line.contains("目前 AC 電源設定索引");
        let is_dc = lower.contains("current dc power setting index")
            || line.contains("当前直流电源设置索引")
            || line.contains("目前 DC 電源設定索引");
        if is_ac {
            ac = parse_hex_u32(line);
        } else if is_dc {
            dc = parse_hex_u32(line);
        }
    }
    Some((ac?, dc?))
}

fn secs_to_mins(secs: u32) -> u32 {
    if secs == 0 {
        0
    } else {
        secs.div_ceil(60)
    }
}

#[cfg(windows)]
async fn run_powercfg(args: &[&str]) -> Result<String> {
    let mut cmd = tokio::process::Command::new("powercfg.exe");
    cmd.args(args);
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = timeout(Duration::from_secs(4), cmd.kill_on_drop(true).output()).await??;
    ensure!(
        out.status.success(),
        "powercfg {:?} failed with {}",
        args,
        out.status
    );
    Ok(decode_windows_output(&out.stdout))
}

#[cfg(windows)]
fn decode_windows_output(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    // Windows console `powercfg.exe` on Chinese locales outputs OEM/ACP (GBK/CP936),
    // but hex tokens ("0x...") and ASCII labels are preserved even in lossy decoding.
    // To preserve Chinese AC/DC labels accurately, convert via MultiByteToWideChar(CP_OEMCP).
    use windows::Win32::Globalization::{
        MultiByteToWideChar, CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS,
    };
    if bytes.is_empty() {
        return String::new();
    }
    unsafe {
        let needed = MultiByteToWideChar(CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None);
        if needed > 0 {
            let mut wide = vec![0u16; needed as usize];
            let written = MultiByteToWideChar(
                CP_OEMCP,
                MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
                bytes,
                Some(&mut wide),
            );
            if written > 0 {
                return String::from_utf16_lossy(&wide[..written as usize]);
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

pub async fn query_local_power_policy(prevent_sleep: bool) -> DevicePowerPolicy {
    let mut policy = DevicePowerPolicy {
        prevent_sleep,
        ..DevicePowerPolicy::default()
    };
    #[cfg(windows)]
    {
        let (standby, hibernate, video, lid) = tokio::join!(
            run_powercfg(&["/q", "SCHEME_CURRENT", "SUB_SLEEP", "STANDBYIDLE"]),
            run_powercfg(&["/q", "SCHEME_CURRENT", "SUB_SLEEP", "HIBERNATEIDLE"]),
            run_powercfg(&["/q", "SCHEME_CURRENT", "SUB_VIDEO", "VIDEOIDLE"]),
            run_powercfg(&["/q", "SCHEME_CURRENT", "SUB_BUTTONS", "LIDACTION"]),
        );
        let mut any_ok = false;
        if let Ok(text) = standby {
            if let Some((ac, dc)) = parse_powercfg_ac_dc(&text) {
                policy.ac_sleep_timeout_mins = secs_to_mins(ac);
                policy.dc_sleep_timeout_mins = secs_to_mins(dc);
                any_ok = true;
            }
        }
        if let Ok(text) = hibernate {
            if let Some((ac, dc)) = parse_powercfg_ac_dc(&text) {
                policy.ac_hibernate_timeout_mins = secs_to_mins(ac);
                policy.dc_hibernate_timeout_mins = secs_to_mins(dc);
                any_ok = true;
            }
        }
        if let Ok(text) = video {
            if let Some((ac, _)) = parse_powercfg_ac_dc(&text) {
                policy.display_timeout_ac_mins = secs_to_mins(ac);
                any_ok = true;
            }
        }
        if let Ok(text) = lid {
            if let Some((ac, dc)) = parse_powercfg_ac_dc(&text) {
                policy.lid_close_ac_action = LidCloseAction::from_powercfg_index(ac);
                policy.lid_close_dc_action = LidCloseAction::from_powercfg_index(dc);
                any_ok = true;
            }
        }
        policy.os_query_ok = any_ok;
    }
    policy.summary = policy.format_summary();
    policy
}

pub async fn apply_local_power_policy(requested: &DevicePowerPolicy) -> Result<DevicePowerPolicy> {
    ensure!(
        requested.ac_sleep_timeout_mins <= 1440
            && requested.dc_sleep_timeout_mins <= 1440
            && requested.ac_hibernate_timeout_mins <= 1440
            && requested.dc_hibernate_timeout_mins <= 1440
            && requested.display_timeout_ac_mins <= 1440,
        "电源超时时间不能超过 1440 分钟"
    );
    #[cfg(windows)]
    {
        let ac_sleep = requested.ac_sleep_timeout_mins.to_string();
        let dc_sleep = requested.dc_sleep_timeout_mins.to_string();
        let ac_hib = requested.ac_hibernate_timeout_mins.to_string();
        let dc_hib = requested.dc_hibernate_timeout_mins.to_string();
        let disp_ac = requested.display_timeout_ac_mins.to_string();
        let lid_ac = requested.lid_close_ac_action.powercfg_index().to_string();
        let lid_dc = requested.lid_close_dc_action.powercfg_index().to_string();

        run_powercfg(&["/change", "standby-timeout-ac", &ac_sleep]).await?;
        let _ = run_powercfg(&["/change", "standby-timeout-dc", &dc_sleep]).await;
        let _ = run_powercfg(&["/change", "hibernate-timeout-ac", &ac_hib]).await;
        let _ = run_powercfg(&["/change", "hibernate-timeout-dc", &dc_hib]).await;
        let _ = run_powercfg(&["/change", "monitor-timeout-ac", &disp_ac]).await;
        // Desktop motherboards may omit lid button sub-settings; treat lid updates as best-effort.
        let _ = run_powercfg(&[
            "/setacvalueindex",
            "SCHEME_CURRENT",
            "SUB_BUTTONS",
            "LIDACTION",
            &lid_ac,
        ])
        .await;
        let _ = run_powercfg(&[
            "/setdcvalueindex",
            "SCHEME_CURRENT",
            "SUB_BUTTONS",
            "LIDACTION",
            &lid_dc,
        ])
        .await;
        let _ = run_powercfg(&["/setactive", "SCHEME_CURRENT"]).await;
        let mut updated = query_local_power_policy(requested.prevent_sleep).await;
        if !updated.os_query_ok {
            updated = requested.clone();
            updated.summary = updated.format_summary();
        }
        Ok(updated)
    }
    #[cfg(not(windows))]
    {
        let _ = requested;
        bail!("remote OS sleep policy requires Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_english_and_chinese_powercfg_outputs() {
        let en = "\
Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)
  Subgroup GUID: 238c9fa8-0aad-41ed-83f4-97be242c8f20  (Sleep)
    Power Setting GUID: 29f6c1db-86da-48c5-9fdb-f2b67b1f44da  (Sleep after)
      Current AC Power Setting Index: 0x00000000
      Current DC Power Setting Index: 0x00000708
";
        assert_eq!(parse_powercfg_ac_dc(en), Some((0, 1800)));
        assert_eq!(secs_to_mins(1800), 30);

        let zh = "\
电源方案 GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (平衡)
  子组 GUID: 4f971e89-eebd-4455-a8de-9e59040e7347  (电源按钮和盖子)
    电源设置 GUID: 5ca83367-6e45-459f-a27b-476b1d01c936  (合上盖子操作)
      当前交流电源设置索引: 0x00000000
      当前直流电源设置索引: 0x00000001
";
        let (ac, dc) = parse_powercfg_ac_dc(zh).unwrap();
        assert_eq!(
            LidCloseAction::from_powercfg_index(ac),
            LidCloseAction::DoNothing
        );
        assert_eq!(
            LidCloseAction::from_powercfg_index(dc),
            LidCloseAction::Sleep
        );
    }
}
