# MoonDrop 3.0 Capture Engine (`moondrop-capture.exe`) — Track H

Reproducible white-label Windows x64 build, hardening patches, and local-only verification harness for `moondrop-capture.exe`, the headless capture worker managed by `MoonDropService`.

## Upstream Baseline & Locked Inputs

| Component | Source / Version | Pin / SHA-256 |
| --- | --- | --- |
| Upstream repository | `https://github.com/ClassicOldSong/Apollo.git` (`v0.4.6`) | `0cd32abaaa141d262477d039ac447b38fe99c394` |
| `third-party/build-deps` | `https://github.com/LizardByte/build-deps.git` | `cf5dffaf4c62a5e5e2949c37b642cfc5ad962b98` |
| Submodule tree lock | `submodules.lock.txt` (25 recursive entries) | `dfdf481fd43ae922137403b9fc69a7e59f1be78f2f2a8b17c6347667ae7e9fd8` |
| MSYS2 UCRT64 base | `msys2-base-x86_64-20261216.tar.xz` | `4fc0648206189b7a97146dcd52ab305e26f64475910d7933f2e905d3d5c2b702` |
| UCRT64 package lock | `ucrt64-packages.lock.txt` (156 packages) | `03e70c569126b7c89582e9ae4bbff5f69e9f476eb05f3124eaa7b44b7112a0bb` |
| UCRT64 package archive hashes | `ucrt64-cache.sha256` | `e51e08fbacc689595a8bd5af86afead16f36001ab3954854e87bd180951f64fc` |
| Boost CMake archive | `boost-1.88.0-cmake.tar.xz` | `f48b48390380cfb94a629872346e3a81370dc498896f16019ade727ab72eb1ec` |
| Branding icon | `MoonDrop.ico` (4 DIB entries: 16/32/48/256 px, derived from `crates/moondrop-ui/build.rs`) | `9815c0033d3cc9d455f35145b857e97a7e19cd36c7e781ae0a6f38e7b61fe9b3` |

## Patch Series (`git apply --check --whitespace=error-all`)

All patches apply cleanly in order to baseline commit `0cd32abaaa141d262477d039ac447b38fe99c394`:

| File | Size | SHA-256 | Purpose |
| --- | --- | --- | --- |
| `0001-moondrop-3.0.0-build.patch` | 20,861 B | `a44d765bfab3f07d4d98d74053c4d1a0296829410fdf805b4beb439571f12e79` | Windows AMD64 UCRT64 static CMake/Ninja build, removes tray/UPnP/auxiliary `tools/`/packaging targets, embeds `MoonDrop.ico` and PE `VERSIONINFO` (`MoonDrop`, `moondrop-capture.exe`, `3.0.0.0`, `MoonDrop 捕获引擎`). |
| `0002-moondrop-3.0.0-worker.patch` | 178,909 B | `f5e58f8676840e05254d34198d3c8ccee2aa7ff4e6d7c49ee99f7e3061923767` | Headless worker hardening: disables driver auto-install/mDNS discovery/external command hooks, forces mandatory LAN & WAN encryption, de-brands runtime identifiers/logs and `src_assets/windows/assets/apps.json`, restricts CLI arguments, decouples app termination from synchronous virtual-display retry storms (`H-07`), adds atomic durable Win32 file replacement (`H-08`), typed display, encoder and FEC config persistence (`H-10`), and cooperative drain hook (`H-06`). |
| `0003-moondrop-3.0.0-control.patch` | 160,459 B | `dc0ab9d03ef7276468e8f57b9e549159e109d34552298ae0c49d97c66057f2ad` | Loopback-only (`127.0.0.1`) mTLS `MoonDropService` control channel: pinned client cert, 60 s rotating bearer tokens, strict `Host`/`Origin`/query validation, zero CORS headers, disabled browser/admin routes, atomic durable `state.json` mutations with rollback (`H-08`), field-level client patching (`H-09`), typed display/encoder/FEC endpoints and per-session RTSP FEC selection (`H-10`), `current_app`/session-state exposure on `/api/apps` (`H-11`), production cooperative drain via `POST /api/shutdown` + piped-stdin `stop\n` within a 5 s hard deadline (`H-06`), and final log de-branding (`H-01`). |

### Supporting Scripts

| File | Size | SHA-256 | Purpose |
| --- | --- | --- | --- |
| `build-capture.ps1` | 14,254 B | `9d754f93fef4b16f8c263750c313d573b6c7ab0c29f2b9bbcf387d3ef8e34087` | End-to-end deterministic build, staging, PE/DLL closure verification, and acceptance trigger. Redirects all caches/temps under `F:\moondrop-build-cache\`. |
| `verify-capture.py` | 24,348 B | `7dabd624d6710bb55e70a4230ba150fa37554ee6b64a26a8f6e42485b040f7dc` | Local-only empty-`PATH` acceptance harness: full ASCII & UTF-16LE forbidden-brand scan across all staged files (`H-01`), embedded icon resource check, `--version` and CLI rejection, loopback-only `127.0.0.1:49990` bind, mTLS/Origin/Host/CORS/token-rotation/disabled-route probes, fast `POST /api/apps/close` (`H-07`), atomic write failure preservation & rollback (`H-08`), field-level client patching & restart persistence (`H-09`), typed display/encoder/FEC updates, write failure rollback and restart checks for all three FEC values (25, 10, 40) (`H-10`), `GET /api/apps` state fields (`H-11`), and both `POST /api/shutdown` and stdin `stop\n` clean exit `0` (`H-06`). |

## Management API & Shutdown Contract (`127.0.0.1:47990`)

- **Transport & Auth**: HTTPS over literal `127.0.0.1:47990` (TLS >= 1.2, no tickets/renegotiation/session cache). Server cert is `<appdata>\credentials\management.pem` + `management.key`; client must present pinned leaf `<appdata>\credentials\service.pem`.
- **Mandatory Request Constraints**: Remote IP `127.0.0.1`, exact `Host: 127.0.0.1:47990`, no `Origin` header, no `Transfer-Encoding`, no query string, `Content-Type: application/json` (body <= 4096 B) for all `POST` routes. Non-200 responses always return `{"status":false}` with zero CORS headers.
- **Session Login**: `POST /api/login` with `{}` -> `200 {"status":true,"token":"<64-hex>","expires_in":60}`. Pass `Authorization: Bearer <token>` on every subsequent call; re-logging in rotates and invalidates the prior token.
- **Production Cooperative Shutdown (`H-06`)**:
  1. Primary: `POST /api/shutdown` with `{}` (mTLS + Bearer token) -> flushes `200 {"status":true,"draining":true}`, arms a 5 s hard deadline watchdog, tears down HTTP/mTLS/RTSP listeners and active sessions/apps (`terminate(false, false)`), flushes logs, and exits `0`.
  2. Secondary: When spawned by `MoonDropService` with a piped stdin (`FILE_TYPE_PIPE`), writing `"stop\n"` or `"drain\n"` (or closing the pipe write end) triggers the exact same 5 s cooperative drain and exit `0`. Console `SIGINT`/`SIGTERM`/`CTRL_CLOSE_EVENT`/`WM_ENDSESSION` also route into the same idempotent 5 s drain handler.
- **Authorized Routes**:
  - `GET /api/config` -> `{"status":true,"host_name":"MoonDrop","lan_encryption_mode":2,"wan_encryption_mode":2,"fec_percentage":20,"display_mode":"physical|virtual_isolated|virtual_privacy|custom","isolated_virtual_display_option":bool,"dd_configuration_option":"disabled|verify_only|ensure_active|ensure_primary|ensure_only_display","dd_config_revert_on_disconnect":bool,"virtual_display_driver_ready":bool,"encoder_profile":"ultra_sharp|balanced|wan_stable|esports_low_latency|custom","encoder":{...10 whitelisted keys...}}`
  - `POST /api/config/display` with `{"mode":"physical"|"virtual_isolated"|"virtual_privacy"}` -> atomically updates & persists `capture.conf`, returns updated display fields (`400` on invalid enum/extra keys, `500` on I/O failure).
  - `POST /api/config/encoder` with `{"profile":"ultra_sharp"|"balanced"|"wan_stable"|"esports_low_latency"}` -> atomically updates & persists the 10 whitelisted NVENC/AMD/QSV keys to `capture.conf`, returns updated `encoder_profile` + `encoder` (`400` on invalid enum/extra keys, `500` on I/O failure).
    - `wan_stable` limits NVENC VBV headroom for cross-ISP streams. Its exact settings are `{"nvenc_preset":4,"nvenc_twopass":"quarter_res","nvenc_spatial_aq":true,"nvenc_latency_over_power":true,"nvenc_vbv_increase":5,"amd_usage":"lowlatency_high_quality","amd_quality":"balanced","amd_preanalysis":false,"amd_vbaq":true,"qsv_preset":"medium"}`. The snapshot matches all ten fields. `balanced` uses 15% VBV headroom and `ultra_sharp` uses 30%.
  - `POST /api/config/fec` with `{"fec_percentage":25}` -> `200 {"status":true,"fec_percentage":25}`. Send exactly one field with a JSON integer from 10 through 40 inclusive. Missing, duplicate or extra fields, out-of-range values, floats, strings, booleans and null return `400 {"status":false}`. A failed atomic write to `capture.conf` returns `500 {"status":false}` and leaves the in-memory value unchanged.
    - `GET /api/config` returns the current integer `fec_percentage` (default 20) immediately after a successful write. Each new RTSP session reads it once and uses the same percentage for bitrate negotiation and video packetization. Active sessions keep their original setting. No worker restart is required, and the value persists across restarts.
  - `GET /api/apps` -> `{"status":true,"apps":[...],"current_app":"<id or empty>","current_app_id":0,"current_app_uuid":"<uuid or empty>","current_app_name":"<name or empty>","running":bool,"paused":bool,"session_state":"idle|running|paused","active_sessions":0}`
  - `POST /api/apps/close` with `{}` -> terminates active RTSP sessions & active app immediately without synchronous virtual-display retry probing -> `200 {"status":true}`.
  - `GET /api/clients/list` -> `{"status":true,"named_certs":[...]}`
  - `POST /api/pin` with `{"pin":"<4-digits>","name":"<printable 1..64>"}` -> `200 {"status":bool}`
  - `POST /api/clients/update` -> field-level patch: requires `"uuid"` + at least one of `"name"`, `"perm"` (strictly masked within `PERM::capture = 0x07001F00 = 117448448`), `"display_mode"` (`""` or `WxHxFPS`), `"enable_legacy_ordering"` (bool), `"always_use_virtual_display"` (bool). Omitted fields are preserved untouched; unknown keys or forbidden permission bits return `400`; atomic write failures roll back memory and return `500`. Returns `200 {"status":true,"client":{...}}`.
  - `POST /api/clients/unpair` with strictly `{"uuid":"<uuid>"}` -> atomically removes client & stops active session (`200 {"status":true|false}`, `500` on I/O failure).
  - `POST /api/clients/disconnect` with strictly `{"uuid":"<uuid>"}` -> `200 {"status":bool}`.
  - `POST /api/shutdown` with `{}` -> `200 {"status":true,"draining":true}`.

## Build & Verification Instructions

Prerequisites:
- Windows x64 with `F:\moondrop-build-cache` (>= 20 GB free)
- Git, Python 3, Rust (`rustc.exe` used solely to emit `MoonDrop.ico`; no Cargo build is invoked)
- Visual Studio 2022 Build Tools (`dumpbin.exe`)

Run in a dedicated PowerShell 5.1 process:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\patches\capture\build-capture.ps1
```

To re-run standalone acceptance against an existing staged build (`F:\moondrop-build-cache\stage\capture\`):

```powershell
python.exe -B -X utf8 .\patches\capture\verify-capture.py
```

## Staged Artifact Whitelist & Verification Properties

`F:\moondrop-build-cache\stage\capture\` strictly contains **36 files** and nothing else:
- `moondrop-capture.exe` (30,775,808 bytes, SHA-256 `0713aec5304e190461873a47586db794f2684e643bb58d1e550ceeb95d5e5647`)
- `assets\apps.json` (de-branded minimal catalog: `Desktop`, `Virtual Desktop`)
- `assets\shaders\directx\*.hlsl` and `assets\shaders\directx\include\*.hlsl` (34 DirectX shaders)

Explicitly excluded (zero occurrences in stage):
- Zero bundled third-party DLLs (all 83 PE imports reported by `dumpbin /dependents` resolve exclusively to Windows OS DLLs and `api-ms-win-*` API sets)
- Zero forbidden brand strings across all 36 staged files (0 ASCII hits, 0 UTF-16LE hits for `Apollo|Sunshine|Moonlight|EasyTier|RustDesk|SudoMaker|ClassicOldSong|LizardByte|Artemis`)
- Zero `tools/`, `web/`, `sunshinesvc.exe`, `Uninstall.exe`, or scripts

Verified PE `FileVersionInfo`:
- `ProductName`: `MoonDrop`
- `CompanyName`: `MoonDrop`
- `FileDescription`: `MoonDrop 捕获引擎`
- `OriginalFilename`: `moondrop-capture.exe`
- `InternalName`: `moondrop-capture`
- `FileVersion` / `ProductVersion`: `3.0.0.0` (binary fixed version `3.0.0.0`)

## License & Source Archiving Note

- **License**: Upstream ClassicOldSong/Apollo (derived from LizardByte/Sunshine) is licensed under **GNU General Public License v3.0 only (`GPL-3.0-only`)** (`LICENSE` in `apollo-src`). Statically linked third-party dependencies (FFmpeg/build-deps, Boost, OpenSSL, Opus, libcurl, MinHook, libdisplaydevice, ViGEmClient, Simple-Web-Server, moonlight-common-c/enet, nanors, inputtino, etc.) retain their respective upstream licenses (`third-party/*/LICENSE*` and UCRT64 package licenses under `msys64/ucrt64/share/licenses/`).
- **Process Boundary**: `moondrop-capture.exe` runs as an isolated standalone process communicating with `MoonDropService` exclusively over the local loopback mTLS management channel and streaming sockets; it is not linked into MoonDrop's Rust binaries.
- **Distribution & Archiving Requirement**: Whenever `moondrop-capture.exe` is distributed outside internal development, archive and provide the complete Corresponding Source required by GPL-3.0 §6:
  1. Upstream Apollo baseline commit `0cd32abaaa141d262477d039ac447b38fe99c394` with all locked submodules listed in `submodules.lock.txt` (including `third-party/build-deps` at `cf5dffaf4c62a5e5e2949c37b642cfc5ad962b98`).
  2. The complete patch series `0001-moondrop-3.0.0-build.patch`, `0002-moondrop-3.0.0-worker.patch`, and `0003-moondrop-3.0.0-control.patch`.
  3. Build and toolchain lock files (`build-capture.ps1`, `ucrt64-packages.lock.txt`, `ucrt64-cache.sha256`, Boost 1.88.0 archive reference) sufficient to reproduce the binary.
  4. Verbatim copies of the `GPL-3.0-only` license (`LICENSE`) and third-party license/copyright notices bundled in a release `THIRD_PARTY_NOTICES` / `licenses/` archive.
