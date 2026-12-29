//! Remote `Ctrl+Alt+Del` (`sas.dll::SendSAS`) and Windows system hotkey injection.
use anyhow::Result;
#[cfg(windows)]
use anyhow::{bail, ensure, Context};
use moondrop_core::protocol::RemoteHotkeyCombo;
#[cfg(windows)]
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeySpec {
    pub vk: u16,
    pub extended: bool,
}

const VK_TAB: u16 = 0x09;
const VK_SHIFT: u16 = 0x10;
const VK_CONTROL: u16 = 0x11;
const VK_MENU: u16 = 0x12;
const VK_ESCAPE: u16 = 0x1B;
const VK_SNAPSHOT: u16 = 0x2C;
const VK_D: u16 = 0x44;
const VK_E: u16 = 0x45;
const VK_R: u16 = 0x52;
const VK_S: u16 = 0x53;
const VK_X: u16 = 0x58;
const VK_LWIN: u16 = 0x5B;
const VK_F4: u16 = 0x73;

const CTRL_SHIFT_ESC: &[KeySpec] = &[
    KeySpec {
        vk: VK_CONTROL,
        extended: false,
    },
    KeySpec {
        vk: VK_SHIFT,
        extended: false,
    },
    KeySpec {
        vk: VK_ESCAPE,
        extended: false,
    },
];
const WIN_D: &[KeySpec] = &[
    KeySpec {
        vk: VK_LWIN,
        extended: true,
    },
    KeySpec {
        vk: VK_D,
        extended: false,
    },
];
const WIN_E: &[KeySpec] = &[
    KeySpec {
        vk: VK_LWIN,
        extended: true,
    },
    KeySpec {
        vk: VK_E,
        extended: false,
    },
];
const WIN_R: &[KeySpec] = &[
    KeySpec {
        vk: VK_LWIN,
        extended: true,
    },
    KeySpec {
        vk: VK_R,
        extended: false,
    },
];
const WIN_TAB: &[KeySpec] = &[
    KeySpec {
        vk: VK_LWIN,
        extended: true,
    },
    KeySpec {
        vk: VK_TAB,
        extended: false,
    },
];
const ALT_TAB: &[KeySpec] = &[
    KeySpec {
        vk: VK_MENU,
        extended: false,
    },
    KeySpec {
        vk: VK_TAB,
        extended: false,
    },
];
const ALT_F4: &[KeySpec] = &[
    KeySpec {
        vk: VK_MENU,
        extended: false,
    },
    KeySpec {
        vk: VK_F4,
        extended: false,
    },
];
const WIN_SHIFT_S: &[KeySpec] = &[
    KeySpec {
        vk: VK_LWIN,
        extended: true,
    },
    KeySpec {
        vk: VK_SHIFT,
        extended: false,
    },
    KeySpec {
        vk: VK_S,
        extended: false,
    },
];
const WIN_X: &[KeySpec] = &[
    KeySpec {
        vk: VK_LWIN,
        extended: true,
    },
    KeySpec {
        vk: VK_X,
        extended: false,
    },
];
const PRINT_SCREEN: &[KeySpec] = &[KeySpec {
    vk: VK_SNAPSHOT,
    extended: true,
}];

/// Returns the ordered press sequence for `SendInput`-based hotkeys.
/// `CtrlAltDel` uses `sas.dll::SendSAS` and `WinL` uses `LockWorkStation()`.
pub(crate) fn hotkey_sequence(combo: RemoteHotkeyCombo) -> Option<&'static [KeySpec]> {
    match combo {
        RemoteHotkeyCombo::CtrlAltDel | RemoteHotkeyCombo::WinL => None,
        RemoteHotkeyCombo::CtrlShiftEsc => Some(CTRL_SHIFT_ESC),
        RemoteHotkeyCombo::WinD => Some(WIN_D),
        RemoteHotkeyCombo::WinE => Some(WIN_E),
        RemoteHotkeyCombo::WinR => Some(WIN_R),
        RemoteHotkeyCombo::WinTab => Some(WIN_TAB),
        RemoteHotkeyCombo::AltTab => Some(ALT_TAB),
        RemoteHotkeyCombo::AltF4 => Some(ALT_F4),
        RemoteHotkeyCombo::WinShiftS => Some(WIN_SHIFT_S),
        RemoteHotkeyCombo::WinX => Some(WIN_X),
        RemoteHotkeyCombo::PrintScreen => Some(PRINT_SCREEN),
    }
}

/// Ensures the Services bit (bit 0 = `1`) is set without clearing Ease-of-Access bit (`2`).
#[cfg(any(windows, test))]
fn next_sas_policy_value(current: Option<u32>) -> Option<u32> {
    let raw = current.unwrap_or(0);
    if raw & 1 == 0 {
        Some(raw | 1)
    } else {
        None
    }
}

#[cfg(windows)]
fn ensure_software_sas_generation() {
    use windows::{
        core::w,
        Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
            HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE,
            REG_VALUE_TYPE,
        },
    };
    let mut key = HKEY::default();
    let subkey = w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
    let value_name = w!("SoftwareSASGeneration");
    // SAFETY: static NUL-terminated UTF-16 strings; key is always closed on success.
    unsafe {
        let status = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey,
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            None,
            &mut key,
            None,
        );
        if !status.is_ok() {
            tracing::debug!(
                "unable to open SoftwareSASGeneration policy key: {:?}",
                status
            );
            return;
        }
        let mut raw = 0u32;
        let mut size = size_of::<u32>() as u32;
        let mut kind = REG_VALUE_TYPE::default();
        let current = (RegQueryValueExW(
            key,
            value_name,
            None,
            Some(&mut kind),
            Some((&mut raw as *mut u32).cast::<u8>()),
            Some(&mut size),
        )
        .is_ok()
            && kind == REG_DWORD
            && size as usize == size_of::<u32>())
        .then_some(raw);
        if let Some(next) = next_sas_policy_value(current) {
            let bytes = next.to_le_bytes();
            let set_status = RegSetValueExW(key, value_name, Some(0), REG_DWORD, Some(&bytes));
            if !set_status.is_ok() {
                tracing::debug!("unable to set SoftwareSASGeneration={next}: {set_status:?}");
            }
        }
        let _ = RegCloseKey(key);
    }
}

#[cfg(windows)]
pub fn send_ctrl_alt_del() -> Result<()> {
    use windows::{
        core::{s, w},
        Win32::{
            Foundation::FreeLibrary,
            System::LibraryLoader::{GetProcAddress, LoadLibraryW},
        },
    };
    ensure_software_sas_generation();
    // SAFETY: sas.dll is a system library exporting `VOID WINAPI SendSAS(BOOL AsUser)`.
    // Win32 BOOL is a 32-bit integer (`0` = FALSE). We verify the module handle and export
    // pointer before invoking and always free the module.
    unsafe {
        let module = LoadLibraryW(w!("sas.dll")).context("无法加载系统 sas.dll")?;
        let proc = GetProcAddress(module, s!("SendSAS"));
        let Some(func) = proc else {
            let _ = FreeLibrary(module);
            bail!("sas.dll 缺少 SendSAS 导出函数");
        };
        let send_sas: unsafe extern "system" fn(i32) = std::mem::transmute(func);
        send_sas(0);
        let _ = FreeLibrary(module);
    }
    Ok(())
}

#[cfg(windows)]
fn build_send_input_events(
    keys: &[KeySpec],
) -> Vec<windows::Win32::UI::Input::KeyboardAndMouse::INPUT> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_EXTENDEDKEY,
        KEYEVENTF_KEYUP, VIRTUAL_KEY,
    };
    let make = |spec: KeySpec, key_up: bool| {
        let mut flags = KEYBD_EVENT_FLAGS(0);
        if spec.extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if key_up {
            flags |= KEYEVENTF_KEYUP;
        }
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(spec.vk),
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    };
    let mut events = Vec::with_capacity(keys.len() * 2);
    for &spec in keys {
        events.push(make(spec, false));
    }
    for &spec in keys.iter().rev() {
        events.push(make(spec, true));
    }
    events
}

#[cfg(windows)]
pub fn send_local_hotkey(combo: RemoteHotkeyCombo) -> Result<()> {
    match combo {
        RemoteHotkeyCombo::CtrlAltDel => send_ctrl_alt_del(),
        RemoteHotkeyCombo::WinL => {
            use windows::Win32::System::Shutdown::LockWorkStation;
            // SAFETY: Win32 LockWorkStation takes no pointers or buffers.
            unsafe { LockWorkStation().context("调用 LockWorkStation 失败") }
        }
        other => {
            use windows::Win32::UI::Input::KeyboardAndMouse::{SendInput, INPUT};
            let keys = hotkey_sequence(other).context("未定义的快捷键序列")?;
            let events = build_send_input_events(keys);
            // SAFETY: `events` is a contiguous initialized slice of `INPUT`.
            let sent = unsafe { SendInput(&events, size_of::<INPUT>() as i32) };
            ensure!(
                sent as usize == events.len(),
                "SendInput 仅发送了 {sent}/{} 个按键事件",
                events.len()
            );
            Ok(())
        }
    }
}

#[cfg(not(windows))]
pub fn send_local_hotkey(combo: RemoteHotkeyCombo) -> Result<()> {
    let _ = combo;
    anyhow::bail!("remote hotkeys require Windows")
}

pub async fn execute_remote_hotkey(combo: RemoteHotkeyCombo) -> Result<()> {
    #[cfg(windows)]
    {
        if combo == RemoteHotkeyCombo::CtrlAltDel {
            return tokio::task::spawn_blocking(send_ctrl_alt_del)
                .await
                .context("SAS worker failed")?;
        }
        if crate::desktop_win::service_session()? {
            let exe = std::env::current_exe()?;
            let elevate = combo != RemoteHotkeyCombo::WinL;
            return tokio::time::timeout(Duration::from_secs(4), async {
                let (mut child, _stdout) = crate::launcher::HiddenProcess::start(
                    &exe,
                    &["send-hotkey", combo.cli_name()],
                    crate::launcher::OutputStream::StdoutOnly,
                    elevate,
                )
                .await?;
                anyhow::ensure!(child.success().await?, "发送系统快捷键失败");
                Ok(())
            })
            .await?;
        }
        tokio::task::spawn_blocking(move || send_local_hotkey(combo))
            .await
            .context("hotkey worker failed")?
    }
    #[cfg(not(windows))]
    {
        let _ = combo;
        anyhow::bail!("remote hotkeys require Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotkey_sequences_cover_all_twelve_combos() {
        for combo in RemoteHotkeyCombo::ALL {
            let roundtrip = RemoteHotkeyCombo::from_cli_name(combo.cli_name());
            assert_eq!(roundtrip, Some(combo));
            match combo {
                RemoteHotkeyCombo::CtrlAltDel | RemoteHotkeyCombo::WinL => {
                    assert!(hotkey_sequence(combo).is_none());
                }
                other => {
                    let seq = hotkey_sequence(other).expect("sequence required");
                    assert!(!seq.is_empty());
                    #[cfg(windows)]
                    {
                        use windows::Win32::UI::Input::KeyboardAndMouse::KEYEVENTF_KEYUP;
                        let events = build_send_input_events(seq);
                        assert_eq!(events.len(), seq.len() * 2);
                        // First half presses in order; second half releases in reverse order.
                        unsafe {
                            for (i, spec) in seq.iter().enumerate() {
                                let down = events[i].Anonymous.ki;
                                assert_eq!(down.wVk.0, spec.vk);
                                assert!(!down.dwFlags.contains(KEYEVENTF_KEYUP));
                                let up = events[events.len() - 1 - i].Anonymous.ki;
                                assert_eq!(up.wVk.0, spec.vk);
                                assert!(up.dwFlags.contains(KEYEVENTF_KEYUP));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn sas_policy_enables_service_bit_without_clobbering_ease_of_access() {
        assert_eq!(next_sas_policy_value(None), Some(1));
        assert_eq!(next_sas_policy_value(Some(0)), Some(1));
        assert_eq!(next_sas_policy_value(Some(1)), None);
        assert_eq!(next_sas_policy_value(Some(2)), Some(3));
        assert_eq!(next_sas_policy_value(Some(3)), None);
    }
}
