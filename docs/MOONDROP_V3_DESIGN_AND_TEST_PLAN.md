# MoonDrop 3.0 工程设计与严格验收计划

**Stage 0 · 2026-12-26 · Windows x64 · 供架构、开发及 Gemini Helium (High) 独立验收使用**

本阶段仅做只读调查和规范设计。唯一交付物是 `docs/MOONDROP_V3_DESIGN_AND_TEST_PLAN.md`。以下构建命令、修改点、测试名、门槛、安装和迁移动作均供后续获准阶段执行。本轮没有克隆、安装、编译、启动节点、改配置、操作生产服务或连接远端主机。文中的路径代表目标布局，不能据此对本机两个安装目录执行变更。

## 0. 决策与证据边界

| 轨道 | 选型与可行性 | 仍须拿到的放行证据 |
|---|---|---|
| M 组网 | `moondrop-mesh` 直接依赖上游 Rust 库 2.7.2。与本机两个 EXE 内嵌版本一致。移除外部控制台、RPC 轮询和进程看护 | 瘦身特性在 MSVC 实际链接、Windows 防火墙副作用补丁、2.7.1/2.7.2 混合组网及真实中继版本证明 |
| P 播放 | 静态链接 C 协议库到 `MoonDrop.exe`，MSVC C 桥直接链接同包 FFmpeg 导入库。D3D11 解码和显示共用设备，WASAPI 播放，原生 HWND | 同一帧零拷贝证据、每个 profile 的实测结果、真实 HDR 显示器和高刷新率、独占切换、输入失焦与拖放时序 |
| H 被控 | 固定 Apollo 0.4.6 源码，用 UCRT64/GCC 编译独立 `moondrop-capture.exe`，由唯一产品服务监管。原版 CMake 非直接 MSVC 构建 | 构建依赖锁、移植补丁、干净机驱动信任、开机未登录/锁屏/UAC/用户切换及升级回滚 |
| T 终端 | 同一终端视图提供受授权的 ConPTY 与独立 SSH。复用点对点 TLS/QUIC，新增终端专属授权。移除旧应急桌面 | 现有传输票据没有终端权限，必须完成协议隔离、非特权账户约束、撤销、主机密钥验证及真实回环 |
| B 清洁发行 | 只分发产品清单中的组件，审计文件、二进制、系统注册、网络公告和 UI，严格区分迁移前后 | 许可与著作权材料、老产品归属、签名、嵌套载荷、实际系统差分。合法声明冲突未解决时阻断发行 |

**验收索引**　第 1–4 章定义各模块契约，第 5 章定义 12 类品牌审计和只读扫描核心。第 6 章给出 G0–G8 九道门、31 组单元断言、回环与实机测试、40 个预览画面和发布判决。先核对 0.4 的路径隔离，再执行适用门。

**证据口径**　“本机”来自本次文件、注册表、进程、命令版本、PE 导入/导出或签名只读结果。“上游”来自本次 HTTPS 元数据和固定版本源文件。“设计”是工程选择。“待测”不得报告为通过。未给出吞吐、锁屏成功或云端兼容的实测数字。后文时延、超时和资源阈值均为拟定验收门槛。工作目录未发现 Git 元数据，`git rev-parse HEAD` 失败，禁止虚构当前提交。`Cargo.lock` SHA-256 为 `9D84C15F02BECE1468E382B14B3D3D8866B76BB9199189F7F8A9B8DEA7BA343A`。

### 0.1 现场与仓库差异

| 位置 | 核实的事实 | 3.0 落点 |
|---|---|---|
| 根 `Cargo.toml`、`Cargo.lock` | resolver 2、edition 2021、0.1.0，core/coord/daemon/ui/installer 五成员。锁定 windows 0.61.3、tokio 1.55.0、axum 0.8.9、quinn 0.11.12、rustls 0.23.49、ring 0.17.14、eframe/egui 0.33.3、winit 0.30.13、cc 1.15.0 | 新增 mesh、player、terminal，core 只定义 DTO、权限、配置、迁移和纯状态机。Windows 原生依赖按 target 隔离，不污染 Linux coord。产品版号统一到 3.0.0，协议独立版本化 |
| `moondrop-core/src/config.rs`、`protocol.rs`、`crypto.rs` | 12 个串流档位，FHD 30/60/90/120、QHD 60/90/120/144/165、UHD 60/90/120。已有画质、编码器、HDR、444、音频、热键、窗口和手柄字段。`ConnectMode` 有 Moonlight/RustDesk/ApolloPair。票据字段只有 account/source/target/exp/nonce | 保留旧偏好，补 FHD/UHD 144、165，分离捕获模式和本地热键。连接改为有生命周期的播放计划，终端另签票据。未知旧字段按版本迁移，保留不相关配置 |
| `daemon/src/easytier_mgr.rs:64,169,305`、`service_win.rs:274,456` | 生成 TOML、Job Object 管子进程、执行 `-p 127.0.0.1:15888 -o json peer`。有零节点防抖和网卡变更重启 | 替换为库实例与有代数的快照，复用原有路由判定和防抖语义 |
| `daemon/src/launcher.rs`、`apollo_ctrl.rs`、`desktop_win.rs`、`window_ctrl.rs`、`escape_hotkey.rs` | 外部程序参数、Qt 配置和配对输出解析、查外部 HWND、热键最小化、管理 API、占用/接管。`desktop_win.rs` 存在提升交互用户令牌路径 | 拆成路由/声明/授权、内部捕获管理和播放会话。删除外部窗口自动化和命令行 PIN 解析。终端不得复用提升路径 |
| `daemon/src/ipc_server.rs:97–140`、`transfer_server.rs:57–95,135`、`quic_transport.rs:27–55,176` | 本机 bearer IPC 默认 29877，P2P 默认 29876。TCP 上有 TLS HTTP，UDP 上有 `moondrop-quic-v1`。现有 QUIC 只有 SharedPut/SharedGet，16 KiB 头，未实现交互终端 | 原传输不变。新建 stream/terminal 会话，复用固定对端证书的连接设施，分流后独立鉴权 |
| `ui/src/main.rs`、`app.rs`、`views/*`、`win32_overlay.rs` | `MoonDrop.exe` 先分派预览和 daemon CLI 再启动单实例 Glow UI。窗口 asInvoker。已有悬浮投放条、HUD、设置和设备弹出菜单 | UI 保持 Glow，另建同进程 Win32/D3D11 串流窗口，不向 Glow swapchain 混写。终端共用主题。服务分支不初始化播放设备、Hook 或用户凭据 |
| `installer/src/{lib,gui,payload,engine,config}.rs`、`machine.ps1` | 安装器 requireAdministrator，bin test=false。CORE 已含 MoonDrop.exe 和两个 PS1。NETWORK_RUNTIME 五件另带两个上游安装包、便携 ZIP、应急 MSI。engine 内嵌 machine.ps1 和 Common 脚本，已有配对状态修复、低延迟设置合并及手柄检查 | 更新 manifest/stage、安装引擎、预览、静默参数和所有内嵌脚本。测试放 lib 或 integration。安装预览仅用非提权 example |
| `scripts/windows/` | `build-allinone-installer.ps1:16,50–66,85` 写死本仓 target、追加 ZIP。`install-moondrop.ps1` 另查旧程序。`MoonDrop.Common.ps1:305–320` 含 Any 规则并开放 TCP 47990。`uninstall-moondrop.ps1` 另管清理 | 四脚本同时改用同一清单、服务名、路径、端口和所有权策略。撤销本产品管理口入站例外。移除旧补丁打包 workflow、`patches/moonlight-qt` 的发行引用 |
| `deploy/linux/*/easytier-relay.service` | 两个模板为 `--no-tun`、TCP/UDP 11010、`--relay-network-whitelist "moondrop-*"`。部署 README 指向 v2.7.1 | 保持网络身份、地址分配和白名单，保留外部中继。未对生产机器执行命令，不能据此认定线上二进制版本 |

本机安装落后于仓库布局。`C:\Program Files\MoonDrop` 可见 `moondrop-daemon.exe`、`moondrop-ui.exe`、根目录两个组网 EXE、Packet.dll、WinDivert64.sys、wintun.dll、旧备份和临时安装目录。注册服务为 `MoonDropDaemon`，源码默认已为 `MoonDropService`。进程采样中 daemon 和组网核心在 Session 0，UI 在 Session 1。注册表可见 Wintun 连接名 `et_1`、`Meta`，名称不能证明归属。

`runtime\moonlight` 有 Moonlight.exe 6.2.0.0、Qt6Core 6.12.0.0 等 Qt6/QML/插件、SDL2 2.32.74、SDL3 3.4.18、opus.dll、dav1d.dll、libplacebo-374.dll、OpenSSL 3.6.5、avcodec/avformat 63.1.102、avutil 61.1.102、swscale 10.1.102、portable.dat、缓存及 `Moonlight-*.log`。未见配套开发文件。不能把这个目录作为新 SDK 或运行时依赖源。

`C:\Program Files\Apollo` 有 sunshine.exe 0.4.6、Uninstall.exe、zlib1.dll、`tools\sunshinesvc.exe`、audio-info/dxgi-info、`drivers\sudovda`、scripts、assets/web、assets/shaders、apps.json、配置/证书目录、状态和轮转日志。仅核对目录和指定非敏感文件。注册表另有 **独立** `SunshineService` 指向 `E:\Sunshine\tools\sunshinesvc.exe`。卸载项有 MoonDrop 0.1.0、Apollo 0.4.6、Sunshine 2024.922.10353、RustDesk 1.5.5.29945558、ViGEm Bus Driver 1.22.0。仅凭同名、同版本、同签名或共存不得判为本产品所有。

### 0.2 本机工具链矩阵

本次 `Get-PSDrive` 快照 C 剩 15,339,569,152 B（14.29 GiB），F 剩 126,452,658,176 B（117.77 GiB）。记 `B=F:\moondrop-build-cache`，该目录已存在，本次查看为空。`VS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`，`K=C:\Program Files (x86)\Windows Kits\10`。

| 范围 | 已核对 | 影响 |
|---|---|---|
| OS/硬件 | Windows Professional 24H2 10.0.26120.4250，Secure Boot 注册值 1。显示类注册表有 NVIDIA GeForce RTX 4070 Ti 32.0.16.1088、Microsoft Remote Display、MuMu、GameViewer、SudoMaker Virtual Display 1.10.9.289 | 不能从注册表推定当前活动输出、HDR、165 Hz、解码 GUID、驱动加载或 Test Signing 状态。按 LUID+输出逐个测 |
| Rust | `rustc 1.100.1 (20ddd0171 2026-11-25)`，LLVM 23.1.5，`x86_64-pc-windows-msvc`，Cargo 1.100.1。Git 2.47.1.windows.2，Python 3.10.2，Node v24.18.0、npm.cmd 可定位 | MSRV 静态比较通过，依赖解析和 ABI 独立验收。不要执行会改现有锁文件的隐式更新 |
| MSVC | `VS\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64` 中 cl 文件产品版本 14.44.35230.0、link、dumpbin，MSBuild 17.14.60。`VS\VC\Auxiliary\Build\vcvars64.bat` 存在 | 普通 PowerShell 的 PATH 找不到 cl/msbuild。后续在初始化了 x64 开发环境的独立进程中构建播放器 |
| CMake/Ninja | `VS\Common7\IDE\CommonExtensions\Microsoft\CMake` 下 `CMake\bin\cmake.exe` 3.31.6-msvc6、`Ninja\ninja.exe` 1.12.1，均不在普通 PATH | 显式放进构建子进程 PATH。`VS\VC\vcpkg\vcpkg.exe` 存在，版本文件 2025-11-19，未证明已装 ports |
| SDK | `K\Include\10.0.26100.0`、同版 Lib/um/x64。核对 d3d11*.h、shared/dxgi1_6.h、Audioclient.h 的 IAudioClient3、sas.h、consoleapi.h、d3d11/dxgi/dxguid/avrt/mmdevapi/ole32/xinput/sas.lib，bin/x64 有 rc、fxc、dxc、signtool | dumpbin 确认 Kernel32 导出 Create/Resize/Close/ReleasePseudoConsole，本地 windows 0.61.3 已有前三个绑定。ConPTY 最低 Windows 10 1809。尚未创建 HPCON |
| 外部 SDK | PATH 未找到 protoc、gcc、pacman、nvcc、clang/clang-cl、nasm、openssl、perl。常规 C/F 盘根未见 msys64，Git 自带 bash/perl。WinGet `Gyan.FFmpeg…\ffmpeg-8.0.1-full_build` 实际为 `--enable-static --enable-gpl --enable-version3`，libavcodec 62.11.100、avutil 60.8.100，包内无 .h/.lib/.dll/.a | 不推定全盘缺失。Git Bash 不能替代 UCRT64。C 桥避免 bindgen/libclang。WinGet 包仅可作版本参考 |

### 0.3 依赖锁与可达性

本次通过 HTTPS 读取 crates.io sparse index、GitHub API、raw 固定源文件。三个主要仓库 Git smart HTTP `info/refs?service=git-upload-pack` 均为 200。索引/引用可读不保证所有 submodule、静态包或完整构建可用。未下载完整 SDK 到磁盘。

| 依赖 | 锁定输入和实证 | 要求 |
|---|---|---|
| [EasyTier](https://github.com/EasyTier/EasyTier/tree/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c) | v2.7.2 `2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c`，edition 2024、rust-version 1.95、LGPLv3。两个现场 EXE 的只读字符串均含 `2.7.2-2d5d1c9e-20261223`，core SHA-256 `E0B4C1FDB1041E179235451AD6433D691E4B2978E87E8C762DB48CB7BAA747A9` | [索引](https://index.crates.io/ea/sy/easytier) 最高稳定仅 2.0.3。必须用 git rev。2.7.1 对照 `0d9c52b169dc2112687ddefcf571cd01d383193c`。Windows 发行 ZIP 探测超时，设计无需该 EXE 包 |
| [协议库](https://github.com/moonlight-stream/moonlight-common-c/tree/b9260364ceec3cdf41cd617aab11a7a0bdbdbc6c) | `b9260364ceec3cdf41cd617aab11a7a0bdbdbc6c`，GPLv3。cgutman/enet `dc2b340ad5014bdda041b331a118410569475e04`、sleepybishop/nanors `5c1685d972b1b8c9d1d11891d13b446b38d37415` | C11，MSVC，静态库。用 [vcpkg](https://github.com/microsoft/vcpkg/tree/41536654189961b6bf8ff603207f7efc2cf98ca3) `41536654189961b6bf8ff603207f7efc2cf98ca3` 的 openssl 3.5.10、expat 2.11.0，triplet `x64-windows-static-md` |
| [FFmpeg](https://github.com/FFmpeg/FFmpeg/tree/97bfcd7fe358ea076d7a52b2dcd623df140bcfb6) | 选 [BtbN 归档的 LGPL shared x64 9.1 包](https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/autobuild-2026-12-26-12-40/ffmpeg-n9.1-63-g97bfcd7fe3-win64-lgpl-shared-9.1.zip)，源 `97bfcd7fe358ea076d7a52b2dcd623df140bcfb6`，84,704,248 B。发布 API SHA-256 `c87b9288b5b292f679f3da9ee9a2db9a32fada9166c6f491326b463c5e375494` | BtbN 地址重定向后，显式 Range `84442104-84704247` 得 206，ZIP 中央目录确认有 `include/libavcodec/avcodec.h`、`include/libavutil/hwcontext_d3d11va.h`、`lib/{avcodec,avutil}.lib`、`bin/{avcodec-63,avutil-61,swresample-7,swscale-10}.dll` 等。完整哈希、导出及依赖闭包待验。无手写截断头、无跨包混配 |
| [Apollo](https://github.com/ClassicOldSong/Apollo/tree/0cd32abaaa141d262477d039ac447b38fe99c394) | v0.4.6 `0cd32abaaa141d262477d039ac447b38fe99c394`，GPLv3。其子模块 ClassicOldSong/moonlight-common-c `ad329b240f18826f320ce6a99226b36354b86b59` 与播放器不同 | [build-deps](https://github.com/LizardByte/build-deps/tree/cf5dffaf4c62a5e5e2949c37b642cfc5ad962b98/dist/Windows-AMD64) `cf5dffaf4c62a5e5e2949c37b642cfc5ad962b98` 的 GNU 库已核对树名，禁止与 MSVC 版 FFmpeg 交叉链接 |
| [Opus](https://index.crates.io/op/us/opus) | `opus = "=0.4.0"`，锁 `opusic-sys 0.7.9`，默认 bundled，sys MSRV 1.82，走 `cmake 0.1.58`。无需 generate-binding | 不使用便携版 opus.dll。`audiopus` 稳定 0.2.0 仅作比较，不引入第二个 native links |
| [russh](https://index.crates.io/ru/ss/russh) | `=0.67.1`，MSRV 1.89。索引、static.crates.io 的包 HEAD、[上游示例](https://github.com/Eugeny/russh/blob/44cdd087752f990b02e32ed6558c39050d3bc715/russh/examples/client_exec_interactive.rs) 可达 | 用 Rust SSH 协议栈，无 ssh.exe/libssh。ring 包含原生实现，不能宣称所有传递代码均为 Rust |
| [portable-pty](https://index.crates.io/po/rt/portable-pty)、[vte](https://index.crates.io/3/v/vte) | 0.9.0 包 HEAD 和 [Windows 实现](https://github.com/wezterm/wezterm/blob/5bd1a6af071cb65279e1bd0bd2aa2b455adb0050/pty/src/win/conpty.rs) 可达，未声明 MSRV。`vte = "=0.15.0"`，MSRV 1.62.1，`unicode-width = "=0.2.3"` | 产品使用 windows 0.61.3 直接控制 ConPTY 生命周期。portable-pty 仅作回环对照。vte 只解析字节，屏幕缓冲、字形布局和安全策略由终端模块实现 |

**发行许可是独立硬门。** 直接静态链接 GPLv3 C 库会引入整合程序的 GPL 发行义务，按 GPLv3 兼容发行整个链接产物评审，覆盖复用 UI 的安装器。独立捕获 worker 交付对应修改源码、构建脚本、变更说明和许可证。核查 LGPL 组网库重链接/替换权、FFmpeg 对应源码与配置、OpenSSL/Expat/Opus 等声明、编解码专利及驱动再分发许可。法务确认前不得外发。构建证据、上游源码档和依法提供的完整材料单独归档，不能删改法定版权、伪造签名或给安装载荷增加“法律文件”扫描豁免。若必须随产品呈现的法定原文命中禁词且无法合法满足两项要求，明报 `BLOCKED-LICENSE`，禁止通过拆字、加密或漏扫通关。

### 0.4 构建隔离约定与进程图

后续任何依赖下载前先在每个构建子进程设置下列环境。示例按 Windows PowerShell 5.1 编写，原生程序调用均须检查 `$LASTEXITCODE`。不运行系统级安装命令，不改用户/机器环境变量。仅复用已存在的 Rust 编译器、Windows SDK 和 VS 工具。若需新 Rust 工具链，先在 B 下部署独立 rustup 根。无 F 盘时直接失败。

```powershell
$ErrorActionPreference = 'Stop'
$B = 'F:\moondrop-build-cache'
if (-not (Test-Path -LiteralPath $B -PathType Container)) { throw 'F 盘缓存根不可用' }
$paths = @{
  TEMP='tmp'; TMP='tmp'; TMPDIR='tmp'; CARGO_HOME='cargo-home'; CARGO_TARGET_DIR='target'
  VCPKG_ROOT='vcpkg'; VCPKG_DOWNLOADS='downloads'; VCPKG_DEFAULT_BINARY_CACHE='vcpkg-cache'
  npm_config_cache='npm-cache'; XDG_CACHE_HOME='xdg'; SCCACHE_DIR='sccache'
  PIP_CACHE_DIR='pip-cache'; NUGET_PACKAGES='nuget'; CMAKE_INSTALL_PREFIX='stage'
}
foreach ($key in $paths.Keys) {
  $dir = Join-Path $B $paths[$key]
  [void][IO.Directory]::CreateDirectory($dir)
  [Environment]::SetEnvironmentVariable($key,$dir,'Process')
}
$env:CARGO_INCREMENTAL='0'
$env:VCPKG_DISABLE_METRICS='1'
$env:PROTOC="$B\deps\protoc\bin\protoc.exe"
$env:PROTOC_INCLUDE="$B\deps\protoc\include"
$env:PATH="$B\deps\protoc\bin;$env:PATH"
$env:CARGO_NET_GIT_FETCH_WITH_CLI='true'
```

构建目录固定 `B\build\<component>\<arch>-<profile>`，源码 `B\*-src`，依赖 `B\deps`，预览/证据 `B\evidence\<run-id>`，载荷 `B\stage`。后续改打包脚本同时接受独立 ReleaseRoot/BundleCacheDir/OutputExe，禁止仓库 `target` 回退。缓存、日志、转储、MSYS2 的 HOME/TMP、Git 子模块、CMake FetchContent、vcpkg 工具及其包归 B。对默认写入用户目录的工具在隔离构建账户或进程中将 LOCALAPPDATA/APPDATA/HOME、用户缓存和工具专有下载目录映射至 B，保留现有只读工具的绝对路径，启动前核查最终解析路径。Rust 依赖使用锁版本，调试符号留 F。每门记录前后两盘可用字节并检查文件写入轨迹，任何本任务大文件/缓存写 C 失败。建议 F 余量不足 20 GiB 暂停，不自动清理他人文件。

```text
交互用户 ─ MoonDrop.exe ─┬─ Glow 工作台 / 应急终端视图 ─ russh ─ 对端 SSH:22
                        ├─ 原生串流 HWND + Lunar Bar + D3D11 + WASAPI
                        │        └─ NVHTTP / RTSP / 媒体 / 输入 ─ 对端捕获 worker
                        └─ 本机 IPC / 按 SID 限制的会话管道
Session 0 ─ MoonDropService (MoonDrop.exe run --service)
              ├─ 同进程 mesh + Wintun
              ├─ 已有传输、路由、配对、占用与终端授权 ─ 对端 daemon:29876
              ├─ 监管活动控制台的 moondrop-capture.exe ─ 127.0.0.1:47990
              └─ 已授权用户会话 MoonDrop.exe 终端代理 ─ ConPTY ─ 指定用户 shell
```

服务与 UI 是相同映像的不同进程。UI 一次一个串流，终端和文件传输可并行。捕获、SSH 和文件通道故障相互隔离。应用启动前按模式选择初始化路径。最小 FFmpeg DLL 集放在受 ACL 保护的映像目录，正式版使用延迟加载桥，服务模式不加载解码器。禁止依赖当前目录及用户可写 PATH 搜索 DLL。所有跨层事件带 session_id、device_id、generation，旧代回调直接丢弃。

## 1. 轨道 M · 嵌入式组网

### 1.1 精确依赖与补丁边界

`crates/moondrop-mesh` 只由 daemon 依赖，隔离上游类型。后续首个编译实验使用以下声明。版本和 feature 名已核对，裁剪组合仍需编译证据。

```toml
[target.'cfg(windows)'.dependencies]
easytier = { git = "https://github.com/EasyTier/EasyTier.git", rev = "2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c", default-features = false, features = ["tun", "management", "aes-gcm", "tcp-hole-punch", "upnp", "dns-resolver"] }
```

- `tun` 启用 tun-easytier、smoltcp、linux-netlink 和 Tokio 多线程。`management` 传递启用 web-client、management-rpc、logging 和管理类型，`network_info` 依赖该组合。不启动 Web 客户端、配置服务器、RPC portal、CLI 或第二个日志 subscriber。禁用可选 wireguard、faketcp、websocket、kcp、quic、magic-dns、zstd/lzo、替代分配器。它们与 daemon 自身的 Quinn 无关。若实际中继 URI 不是 UDP/TCP，报“当前网络传输类型不受支持”，补齐测试后才能扩展。
- [工作区清单](https://github.com/EasyTier/EasyTier/blob/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c/Cargo.toml) 的 core/proto 关闭默认特性，依赖 windows 0.62、reqwest 0.13.5，根项目为 0.61/0.12。只跨边界交换自有 DTO、字节和显式所有权句柄。记录 `cargo tree -d`、`cargo tree -p moondrop-mesh -e features`，不强制统一不兼容类型。只初始化一次 rustls provider。
- 上游依赖锁不自动传递。对照 upstream Cargo.lock 锁定 rust-tun `43621f70b02c47086b40d34fdde997719668a6c0`、windivert-rust `3279353956cfe53408d6085f6caf3909a4253582`、thunk `cbbeec75a66b7b3cf0824ae890d9d06bcfb9d1f3`、service-manager-rs `5eb28f7a686858eea4f4933534ed989d3b71dc2a`。检查上游根 patch 是否实际进入图，记录每个解析 SHA。Windows build 脚本有 thunk 和 `third_party\x86_64` 搜索路径。预置 [protoc 29.3 win64](https://github.com/protocolbuffers/protobuf/releases/download/v29.3/protoc-29.3-win64.zip) 的 bin 和 include 并校验 descriptor.proto，防止 `easytier-proto/build/main.rs` 自动下载 26.0-rc1。
- **必须做受控源码补丁。** `easytier/src/instance/virtual_nic.rs:562–585` 创建网卡前调用 `add_self_to_firewall_allowlist`，`arch/windows.rs:206–238,309–338` 会生成旧品牌入站、出站、分组和接口规则。取消自动修改，统一由安装器最小授权。`arch/windows/tun_name.rs:23` 的全局互斥名、默认名称、日志、错误、STUN 默认值、源路径一并审计。禁用广播中继时去掉不必要的 WinDivert 捕获入口及无条件 Windows 依赖，不能只删除 sys。现场核心导入 Packet.dll，不能推断裁剪后仍需要它。
- 在 B 下按固定提交检出后应用版本化补丁，生成可复现的补丁后源树。用根 Cargo 的 git source patch 指向该本地副本或内部已审核的固定 fork rev，记录基线、补丁哈希、最终锁与构建图。不能把未打补丁的 git 直连产物直接发布。保留 `wintun.dll` 0.14.1，现场签名 WireGuard LLC Valid，SHA-256 `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`。只从验证过的再分发包取件，由服务显式指定绝对路径或在受保护映像目录加载。审查 `dumpbin /dependents`、延迟导入与运行时已加载模块，证明不需要 Packet、WinDivert 后再移出清单。

### 1.2 配置和运行契约

用 serde/TOML 类型化序列化，以下示意仅用于隔离夹具。`dev_name` 位于 **[flags]**。生产 identity、assigned_ipv4、三组 STUN、relay 来自已认证 MeshConfig，绝不能沿用示例值。

```toml
instance_name = "MoonDrop"
dhcp = false
ipv4 = "10.77.0.2/24"
listeners = ["udp://0.0.0.0:11010","tcp://0.0.0.0:11010","udp://[::]:11010","tcp://[::]:11010"]
[[peer]]
uri = "udp://127.0.0.1:21010"
[[peer]]
uri = "tcp://127.0.0.1:21010"
[network_identity]
network_name = "moondrop-qa"
network_secret = "synthetic-test-only"
[flags]
dev_name = "MoonDrop"
no_tun = false
enable_encryption = true
encryption_algorithm = "aes-gcm"
default_protocol = "udp"
enable_ipv6 = true
latency_first = true
need_p2p = true
disable_p2p = false
p2p_only = true
bind_device = false
multi_thread = true
disable_udp_hole_punching = false
disable_sym_hole_punching = false
disable_tcp_hole_punching = false
disable_upnp = false
enable_kcp_proxy = false
enable_quic_proxy = false
disable_kcp_input = true
disable_quic_input = true
disable_relay_kcp = true
disable_relay_quic = true
enable_udp_broadcast_relay = false
```

保留 priority 10/20 排序、每地址 UDP 后 TCP 和稳定去重、IPv6 方括号、`stun_servers/tcp_stun_servers/stun_servers_v6`。优先级不保证实际选路。正式启动要求已分配地址，空地址进入 WaitingConfig。`p2p_only = !allow_cloud_relay_emergency`。省略 `data_compress_algo`，通过反读 flags 断言枚举 None，禁止写数字 0 或依赖旧 CLI 参数。无 `rpc_portal`、无 15888、无额外明文网络 TOML。网卡名预检 `GetAdaptersAddresses`、`ConvertInterfaceLuidToAlias` 和所有权 GUID。同名非本产品直接报冲突。上游保留显式名称，空名才生成 et_N。rust-tun 的 Adapter::create 同时用此名作 alias 和 tunnel type，GUID 与名称有关。核对实际 IP、路由、DNS、MTU、NLA 和重建后 GUID，不修改签名驱动描述，不用改名掩盖重复实例。

1. 单一 Tokio actor 串行处理 Start/Reload/Stop/NetworkChanged，`easytier::instance::factory::native_instance_manager_with_runtime(Handle::current())` 持有一个 manager。`easytier::common::config::TomlConfigLoader::new_from_str` 解析，`manager.run_network_instance(cfg, ConfigFileControl::STATIC_CONFIG)?` 同步返回 UUID，内部另起异步 start。上游 [manager.rs:373–438,519–539](https://github.com/EasyTier/EasyTier/blob/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c/easytier-core/src/instance/manager.rs) 可核对。
2. `manager.network_info(id).await` 返回 Option。`collect_network_infos().await` 可诊断全体。按 [api_manage.proto](https://github.com/EasyTier/EasyTier/blob/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c/easytier-proto/proto/api_manage.proto) 校验 running、error_msg、my_node_info.peer_id/virtual_ipv4/stun_info、dev_name 和系统适配器再报 Ready。实例未 ready 时也可能 running=true。无本机行、失败或超时为 Unknown，不是零节点。不要在 runtime 内调用同步 block_on 版本。
3. 按 peer_id 连接 routes、peers、peer_route_pairs。目标按分配地址/设备映射，排除自身。latency_first 模式优先用 next_hop_peer_id_latency_first 与成对的 cost/path_latency 字段，缺失退回普通字段。直接连接要求下一跳为目标且有未关闭的直连 conn。异跳为 Relayed。冲突为 Unknown。优先 default_conn_id，核对 directly_connected_conns。`conns[].stats.latency_us/1000.0` 得毫秒，loss_rate 按比率验证后转百分比，保留 rx/tx 字节计数。多跳路径指标单列，不能把第一跳 RTT 当端到端，路径单位以对照片确认。用现有 P2P ping 补测。禁止把信令服务器算作目标直连。
4. 快照经 watch 发布，保留 1.5 s 超时、成功缓存 3 s、失败 2 s。监控每 3 s，开机最多等网 25 s，启动 18 s 后连续两份可信零节点样本才重启，退避 5 s。配置内容相同无操作。变化时先离线校验、冻结新连接、取消采样、`delete_network_instances([id]).await`，检查返回的**剩余** ID、网卡和端口释放，再启动新代。旧代失效。10 s 超时进 Faulted，禁止重叠抢占端口。新配置失败可恢复仍授权的上一份，登出/吊销严禁回滚。最终停机释放 guard 后 `wait().await` 并清空密钥。
5. 移除 watch_tunnel 的进程扫描、kill、子进程、旧 CLI JSON 解析及路径探测，保留测试夹具作对照。路由 Unknown 不冒充直连。默认禁止中继视频。显式应急时继承 30 fps、默认 3000 kbps 和上传 1.0 Mbps 上限，不覆盖直连偏好。中继身份若无授权的真实版本凭据，只允许报告“本地混合版本互通”，生产兼容结论保持待验。

## 2. 轨道 P · 内置串流窗口与顶部月相控制条

### 2.1 编译、链接与所有权

`crates/moondrop-player` 为 Windows Rust library，`moondrop-ui` 直接链接。Windows 专用依赖沿用 windows 0.61.3，按使用启用 Win32_Graphics_Direct3D、Win32_Graphics_Direct3D11、Win32_Graphics_Dxgi、Win32_Graphics_Dxgi_Common、Win32_Media_Audio、Win32_Media_Multimedia、Win32_UI_Input、Win32_UI_Input_KeyboardAndMouse、Win32_UI_Input_XboxController、Win32_UI_WindowsAndMessaging、Win32_UI_Shell、Win32_System_Com、Win32_System_Ole、Win32_System_Threading、Gaming_Input、Foundation。核对 API 依赖的附加类型后以实际 cargo tree 存档。模块为 session、nvhttp、ffi、video/d3d11、audio/wasapi、input、window、lunar_bar、drop。所有 C 结构、可变参数日志和 FFmpeg 字段访问放到小型 C11 桥，使用锁内 `cc 1.15.0` 编译桥，`cmake = "=0.1.58"` 或 build.rs 调用 CMake 生成静态库。Rust 仅接收稳定的 `#[repr(C)]` POD、长度和不透明指针，Windows 回调使用 system ABI，C 接口用 extern "C"。C 端导出 sizeof/offsetof 测试表，禁止以 Rust 直接实现 varargs、在 FFI 上 unwind、传出借用栈地址或复用已释放裸指针。

以下是后续 x64 Developer PowerShell 中的基线，先在 `B\vcpkg` 检出 0.3 的固定提交，在其目录执行 `bootstrap-vcpkg.bat -disableMetrics`，用该副本安装。设置下载、构建、安装目录均为 B 下的独立路径。Git 的相对操作均用 `-C` 指明外部源。每一步检查返回码。完整 SDK 验签/校验后将其唯一顶层目录内容放至 `B\deps\ffmpeg`，保留 include/lib/bin 结构。用归档 hash 锁定，滚动 latest 不参与构建。

```powershell
$S = "$B\protocol-src"
$O = "$B\build\protocol\x64-Release"
$V = "$B\vcpkg"
git clone --no-checkout https://github.com/moonlight-stream/moonlight-common-c.git $S
git -C $S checkout --detach b9260364ceec3cdf41cd617aab11a7a0bdbdbc6c
git -C $S submodule update --init --recursive
git -C $S submodule status --recursive
& "$V\vcpkg.exe" install openssl:x64-windows-static-md expat:x64-windows-static-md --classic
cmake -S $S -B $O -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DUSE_MBEDTLS=OFF -DCODE_ANALYSIS=OFF -DCMAKE_POLICY_DEFAULT_CMP0091=NEW -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL "-DCMAKE_TOOLCHAIN_FILE=$V\scripts\buildsystems\vcpkg.cmake" -DVCPKG_TARGET_TRIPLET=x64-windows-static-md
cmake --build $O --target moonlight-common-c --parallel 4
```

[上游 CMakeLists](https://github.com/moonlight-stream/moonlight-common-c/blob/b9260364ceec3cdf41cd617aab11a7a0bdbdbc6c/CMakeLists.txt) 默认共享，加入 enet、nanors/rs.c、obl，要求 OpenSSL ≥1.1.1 及 EXPAT，MSVC 带 /WX、/experimental:c11atomics。没有依赖其不存在的 install 目标。按 CMake File API/link probe 导出实际库名、路径和传递项。Rust 链接顺序为 bridge、`moonlight-common-c.lib`、`enet\enet.lib`、静态 Expat、libssl/libcrypto、所需系统库（含 ws2_32、winmm、crypt32、advapi32、user32、bcrypt）、FFmpeg import libs、d3d11、dxgi、dxguid、ole32、avrt、xinput。静态 Expat 用目标提供的宏。构建一个相同 CMake 目标的 C 链接探针比对 Ninja link 命令，不能只把第一个 .lib 给 rustc。自有 HLSL 通过 `K\bin\10.0.26100.0\x64\fxc.exe /nologo /WX /O3 /T ps_5_0 /E main /Fo <B下输出.cso> <源.hlsl>` 构建，顶点程序用 vs_5_0。按输入格式和传递函数锁定变体并嵌入签名资源。全部 MSVC 原生代码使用 /MD 和同一架构，Debug 另建树。检查未解析符号、重复 CRT、导入表、签名和从空目录启动。FFmpeg 在程序入口对照编译时宏与 `avcodec_version()/avutil_version()`、DLL 文件哈希及导出。普通导入会导致服务分支也加载媒体依赖，正式版在最终 MSVC 链接加 `/DELAYLOAD:avcodec-63.dll`、`/DELAYLOAD:avutil-61.dll` 与 delayimp，并在首次调用前安全预加载验证过的绝对路径。发行不复制整套 SDK。

### 2.2 从点击到首帧

1. UI 调本机 `POST /v1/devices/{id}/connect` 的版本化新模式 Desktop。daemon 复用探测、证书固定、IPv6→LAN→mesh、目标服务探活、`claim/takeover` 与终端无关的控制权限。占用时先显示控制者并明确确认，禁止默认接管。返回一次性 StreamPlan（会话、目标、所选地址、端口、预期流服务身份、应用、能力、有效期、路由上限），不再返回“子进程已启动”。计划绑定当前用户与设备，30 s 内消费一次，断开释放 claim。
2. 使用 [Limelight.h](https://github.com/moonlight-stream/moonlight-common-c/blob/b9260364ceec3cdf41cd617aab11a7a0bdbdbc6c/src/Limelight.h) 的 `LiGenerateClientKeyPair`（明确算法、CN=MoonDrop）、`LiGeneratePairingPin`、`LiAllocatePairingContext`、`LiNextPairingStep`。服务端通过已授权 daemon 通道提交 PIN 到本机受限管理 API，与正在等待 PIN 的 `/pair` 并行，不能等其超时后再交 PIN。客户端只向固定目标发 HTTP_REQUEST_DATA 指定的相对地址、方法、查询及正文，禁止代理/重定向。HTTP 用于协议要求的引导，HTTPS 提供客户证书，按 unverifiedCertPem 临时 pin 或 CA+主机名校验。以独立可信通道传来的流服务身份核对 expectedServerId，不能拿 daemon 的 TLS 证书代替捕获证书。仅 LI_PS_OK 持久化用户 DPAPI 身份，失败传 NULL/0 驱动清退。逐次释放 HTTP 数据和 context、PIN、keypair。敏感数据不写命令行、日志或报告。
3. 验 `/serverinfo` 的状态、uniqueid、appversion、GfeVersion、HttpsPort、PairStatus、ServerCodecModeSupport。用 `/applist` 选应用 ID。对 `/launch` 或 `/resume` 生成每次独立的随机 16 B rikey、32 位 rikeyid。与 `remoteInputAesKey` 相同，IV 前 4 B 为 ID 大端，其余清零。传 mode=宽x高x帧率、appid、uniqueid、音频/手柄/优化参数、`localAudioPlayMode=audio_on_host?1:0`，按原样追加 `LiGetLaunchUrlQueryParameters()` 的 `&corever=1`。验证返回的 `sessionUrl0` 地址和端口与计划一致。3.0 双端要求 rtspenc 和音视频加密，拒绝静默降级。
4. 线程独占调用 `LiInitializeServerInformation/StreamConfiguration/ConnectionCallbacks/VideoCallbacks/AudioCallbacks`，填充 SERVER_INFORMATION 四个字符串和能力掩码。填写 STREAM_CONFIGURATION 的尺寸、fps、kbps、clientRefreshRateX100、色域、范围、AUDIO_CONFIGURATION_STEREO、ENCFLG_ALL。跨网/隧道显式 STREAM_CFG_REMOTE 与 1024 B 初值，不能仅凭私网 IP 判 LAN。已验证 LAN 可按 MTU 提升。调用 `LiStartConnection` 后 C 库负责 RTSP、控制、RTP、重排和 FEC。记录 stageStarting/Complete/Failed、termination、首包/首帧及 `LiGetEstimatedRttInfo` 等。播放开始以首帧 Present 确认为准。
5. C 库有全局状态，进程内互斥。Disconnected → Planning → Pairing → Launching → Starting → Playing → Stopping → Closed。阻塞启动仅用 `LiInterruptConnection` 取消，等 Start 返回再处理结果，启动失败库内部可能已 Stop。已连接则控制线程唯一一次 `LiStopConnection`。回调只投递事件，禁止自身 join。先停输入、发送中和包、唤醒取帧者，保证停止回调令取帧线程退出，再释放回调上下文、GPU/音频与窗口。取消、被接管、设备丢失、服务退出各带原因，`quit_after` 只关闭本会话有权关闭的应用。

### 2.3 能力交集与格式矩阵

有效模式 = 用户请求 ∩ 主机 ServerCodecModeSupport ∩ 当前编码器实测 ∩ C 库格式 ∩ FFmpeg 解码配置 ∩ 显卡 profile/像素格式/尺寸 ∩ 当前输出。优先用户显式要求，自动模式在满足色深和采样前提下选已验收的低延迟路径。SCM 与 VIDEO_FORMAT 是两套位定义，绝不能直接按位与。

| 编码和采样 | SCM 十六进制 → VIDEO_FORMAT 十六进制 | Windows 目标及限制 |
|---|---|---|
| H.264 High 420 8 | 0001 → 0001 | H264_VLD_NOFGT，NV12，SDR |
| H.264 High 444 8 | 40000 → 0004 | 不预设 D3D11VA High444，优先验证软件 yuv444p 三平面路径。无 H.264 HDR10 档 |
| HEVC Main / Main10 420 | 0100 → 0100，0200 → 0200 | HEVC_VLD_MAIN / MAIN10，NV12 / P010。10 bit 可为 SDR |
| HEVC RExt 444 8 / 10 | 80000 → 0400，100000 → 0800 | SDK 有 MAIN_444 / MAIN10_444，选定 FFmpeg 的 DXVA HEVC 表只列 Main/Main10。不得仅凭 SDK 或能创建纹理宣称 RExt 硬解 |
| AV1 Main 420 8 / 10 | 10000 → 1000，20000 → 2000 | AV1_VLD_PROFILE0，NV12 / P010 |
| AV1 High 444 8 / 10 | 200000 → 4000，400000 → 8000 | AV1_VLD_PROFILE1，AYUV / Y410。固定源码 [av1dec.c](https://github.com/FFmpeg/FFmpeg/blob/97bfcd7fe358ea076d7a52b2dcd623df140bcfb6/libavcodec/av1dec.c#L655) 和 [dxva2.c](https://github.com/FFmpeg/FFmpeg/blob/97bfcd7fe358ea076d7a52b2dcd623df140bcfb6/libavcodec/dxva2.c#L655) 有该映射，具体 DLL 编译选项、GPU 及主机能否输出须逐项实测 |

自动模式依次尝试同格式直接路径、同格式 GPU 复制、允许的软件解码，再征得同意改 420/SDR 或降低帧率。严格 444/HDR/硬解/零拷贝模式任何一项不符即返回具名失败。软件 AV1 需校验实际存在 libdav1d 等解码器。不能把 420 升采样称为 444。`1920×1080 / 2560×1440 / 3840×2160` 各覆盖 60、90、144、165 fps，保留原 30/120 档。FPS、显示器 Hz、主机实际编码速率、DXGI 实际显示速率分别记录。每帧预算分别为 16.667、11.111、6.944、6.061 ms。

### 2.4 GPU 数据流与显示

1. 根据 HWND 最近 HMONITOR 从 DXGI 枚举输出，选匹配的 Adapter LUID。`D3D11CreateDevice` 传显式 adapter、D3D_DRIVER_TYPE_UNKNOWN、BGRA_SUPPORT|VIDEO_SUPPORT，尝试 FL11_1/11_0。查询 ID3D11VideoDevice/VideoContext。用 GetVideoDecoderProfileCount/GetVideoDecoderProfile、CheckVideoDecoderFormat、GetVideoDecoderConfigCount/GetVideoDecoderConfig、CheckFormatSupport、测试解码和实际创建 SRV/VideoProcessorInputView 共同决定支持。检测 `avcodec_get_hw_config` 的 D3D11VA 和 AV_PIX_FMT_D3D11。不用 WARP 作为性能证据。
2. `av_hwdevice_ctx_alloc(AV_HWDEVICE_TYPE_D3D11VA)` 后在 AVD3D11VADeviceContext 中设置 AddRef 后的同一 device，`av_hwdevice_ctx_init`。解码器持有 av_buffer_ref，get_format 选择 `AV_PIX_FMT_D3D11`。用 `avcodec_get_hw_frames_parameters` 获取解码器要求的对齐、sw_format 和池大小，初始池加 3 个在途槽，校验驱动限制后 `av_hwframe_ctx_init`，设置 hw_frames_ctx，打开低延迟解码器。按码流 profile/分辨率变化重建。禁止硬编码 4K 高度为纹理有效区域。使用实际裁剪和 visible rect。
3. 视频选择 `CAPABILITY_PULL_RENDERER`，submitDecodeUnit=NULL，不与 DIRECT_SUBMIT 并开。专用线程 `LiWaitForNextVideoFrame`，短时清队列用 Poll，停机 `LiWakeWaitForVideoFrame`。按 DECODE_UNIT.bufferList 原序合并参数集和图像，校验 fullLength、上限 32 MiB、加法溢出和链长，尾部 AV_INPUT_BUFFER_PADDING_SIZE 清零。压缩包可复制，像素面不得回读。保存 presentationTimeUs、frameNumber、RTP 时间和接收/排队时间。`avcodec_send_packet` 遇 EAGAIN 先排空 receive 再重送该包。每个 frame handle 恰好 Complete 一次，错误返回 DR_NEED_IDR，异步错误用 LiRequestIdrFrame，限频重同步。不得随意丢参考帧，拥塞优先丢已经解码的旧画面。
4. AVFrame.data[0] 为 ID3D11Texture2D，data[1] 是按 intptr_t 解释的 array slice，0 合法。解码和绘制统一 GPU 执行线程或共享与 FFmpeg 相同的递归锁，启用 ID3D11Multithread 保护。锁内不等网络、垂直同步或消息泵。已解码展示槽深 1，替换释放旧引用。用 av_frame_ref 保留切片直到 GPU query/fence 确认已不再读取，显式解绑 SRV/RTV，禁止只 AddRef 纹理后让解码器复用 slice。
5. **Z0** 直接在解码 array slice 建兼容 SRV（确实成功才用）并 HLSL 采样，或从该 slice 创建 VideoProcessorInputView，以 VideoProcessorBlt 直达后缓冲。DXGI/D3D11 对 `D3D11_BIND_DECODER` 数组的 SRV 有限制，不能假定绑定标志即保证成功。优先验证 VP 输入输出格式、色彩空间转换、缩放、HDR 值，关闭自动图像增强和无关去隔行。**Z1** 若 VP 不满足而 SRV 不可用，CopySubresourceRegion 仅复制目标 slice 到同格式可采样纹理一次。**S** 为软件解码+上传。Z1 无 CPU 回读，单列 GPU 复制次数。只有 Z0 可标“零拷贝”。运行帧禁止 Map 读、staging readback、av_hwframe_transfer_data、CPU swscale。仅测试采样器可隔离回读。
6. NV12 的 Y/UV 用 R8_UNORM、R8G8_UNORM，P010 用 R16_UNORM、R16G16_UNORM（取高 10 位，低 6 位填零）。Texture2DArray 按切片采样，校正 chroma siting、半像素、可见边界和奇数裁剪。AYUV 兼容 RGBA8 视图按 V,U,Y,A 重排。Y410 用 R10G10B10A2 按 U,Y,V,A 解包，alpha 置 1。软件 yuv444p/yuv444p10le 按各自 linesize 上传三个 R8/R16 全尺寸面，10 位低位对齐另作归一化。4:4:4 不做半分辨率色度过滤。
7. 颜色优先 AVFrame 的 range/primaries/trc/colorspace，再取流元数据与协商值。有限范围 8 位 Y=(Y−16)/219、C=(C−128)/224，10 位用 64/876 和 512/896。全范围用 255 或 1023 和对应中心。Kr/Kb 按 601、709、2020 NCL 分别为 .299/.114、.2126/.0722、.2627/.0593。R′=Y′+2(1−Kr)Cr，B′=Y′+2(1−Kb)Cb，G′=(Y′−KrR′−KbB′)/(1−Kr−Kb)。转换到线性光再混合 UI，独立处理 PQ/ST2084、SDR 传递函数和色域，避免重复 PQ 或 sRGB。SDR 显示 HDR 时用明确标识的 tone map 或重协商。
8. `CreateSwapChainForHwnd`，FLIP_DISCARD，双缓冲，SampleDesc.Count=1，SDR BGRA8 + RGB_FULL_G22_NONE_P709。检查 IDXGIFactory5::CheckFeatureSupport(DXGI_FEATURE_PRESENT_ALLOW_TEARING)。窗口化/无边框支持时创建 ALLOW_TEARING，在 SyncInterval=0 且非独占时才用 `Present(0,DXGI_PRESENT_ALLOW_TEARING)`。其他情况 Present(1,0) 或独占低延迟 Present(0,0)。窗口化可启用 FRAME_LATENCY_WAITABLE_OBJECT、SetMaximumFrameLatency(1)，等待与中断事件合并。D3D11 独占不用该 waitable 标志，按需重建链，关闭等待句柄。MakeWindowAssociation 禁止默认 Alt+Enter。
9. HDR 要求有效 PQ/2020 元数据、10 位流、IDXGIOutput6::GetDesc1 与实际高级颜色状态、R10G10B10A2_UNORM 和 CheckColorSpaceSupport 返回 PRESENT。调用 `SetColorSpace1(DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020)`。用 LiGetCurrentHostDisplayHdrMode、LiGetHdrMetadata 和码流 side data 更新 IDXGISwapChain4::SetHDRMetaData(HDR10)。色度按 50000，MaxMasteringLuminance 按 nit，Min 按 0.0001 nit，校验 MaxCLL/FALL。缺失不伪造，回 SDR 清 metadata、重设颜色空间和格式。跨屏、WM_DISPLAYCHANGE、HDR 切换重查。
10. WM_SIZE 为零或遮挡暂停提交，恢复时处理 DXGI_STATUS_OCCLUDED。ResizeBuffers 前停止引用旧代、等待在途、解绑和释放全部后缓冲视图。DEVICE_REMOVED/RESET 记录 GetDeviceRemovedReason，释放帧池→解码器上下文→视图/链→设备，重新枚举后请求 IDR。连续两次重建失败安全离开，恢复光标和窗口。测试用 D3D11 debug layer 和 ReportLiveDeviceObjects 验证无残留。

### 2.5 低延迟音频

- 复制 AudioRendererInit 的 OPUS_MULTISTREAM_CONFIGURATION，目标 48 kHz、双声道、1 stream/1 coupled、映射 0/1。核验实际协商、samplesPerFrame，不能固定每包 20 ms。单流立体声用 `opus::Decoder`，多流须匹配 multistream 实现或重协商，禁止错误解交织。回调只复制压缩包入有界队列。解码线程 PLC 处理缺包，主时钟用样本计数，输入静音和停流分开处理。
- 以每声道 sample frame 记数的 SPSC PCM 环，容量 2880 frames（60 ms），目标 480–960（10–20 ms）。消费方过量时抛弃最旧整帧回目标深度，生产者不越权写读指针。欠载填零或 AUDCLNT_BUFFERFLAGS_SILENT，永不重播旧 PCM。首帧、溢出/欠载、静音和切换统计独立。
- WASAPI 专用 COM 线程，通过 IMMDeviceEnumerator 获取默认 render endpoint，Activate IAudioClient3，GetMixFormat/IsFormatSupported，GetSharedModeEnginePeriod。选择最小合法 fundamental 倍数，向上调整至线程能稳定维持的周期。InitializeSharedAudioStream(EVENTCALLBACK)、SetEventHandle、GetService(IAudioRenderClient/IAudioClock)、Start。每事件按 bufferSize−GetCurrentPadding 写入，格式不符在环前重采样/映射。周期锁定查询当前周期重试，缺接口降级事件型 IAudioClient 共享模式并标记。使用 MMCSS Audio/Pro Audio，停止时撤销。设备失效通知重建，重查周期并清环。
- `mute_on_focus_loss` 以本串流窗口族真正失焦判断，控制条和菜单仍属同一窗口。失焦立即清队列、进静音代并持续消费，恢复淡入 5 ms，只用新代音频。`audio_on_host` 仅影响发往主机的 launch/resume，不改系统静音和音量。二者四种组合逐项测试。A/V 差由音频时钟和视频 PTS 同基准换算，长期漂移以小幅重采样调节，禁止不断堆积。

### 2.6 输入、顶部 Lunar Bar 与精确状态机

`MoonDrop · 串流 · <设备别名>` 为顶层 Win32 窗口，DPI awareness PerMonitorV2。控制条是同 HWND 内有独立焦点、命中区、无障碍节点和键盘导航的原生控件层，egui 生成布局和 mesh，D3D11 最后合成，避免独占模式依赖外部置顶窗口。下拉与二级菜单也在同一表面合成。获得窗口焦点后将内部焦点交给控制条首个可用控件，支持 Tab/方向键/Enter/Esc。使用 `theme.rs` 的 #131126 夜底、#1E1A38 表面、#6B5CE7 主色、#43BEE8 链路状态和月相图标。顶部居中、距安全区 12 DIP，高 48 DIP，小屏收纳到更多菜单。展示别名、链路/延迟、实际格式和帧率，提供窗口模式、鼠标模式、音量、发送系统键、文件投放、释放、断开。危险动作需要明确选择。隐藏时无透明点击区域。

**输入源和线程。** 每进程一个 Raw Input 注册管理器，使用 RegisterRawInputDevices 绑定当前串流 HWND，关闭时 RIDEV_REMOVE 且 hwndTarget=NULL，协调 winit 的原有注册与恢复。窗口线程注册 UsagePage=1/Usage=2 的 mouse，`WM_INPUT → GetRawInputData`。前台 RIM_INPUT 按要求交 DefWindowProc 清理。相对模式使用 lLastX/Y，超 i16 分段，`LiSendMouseMoveEvent`。绝对设备处理 MOUSE_MOVE_ABSOLUTE、VIRTUAL_DESKTOP 和负原点，从 0…65535 映射到物理桌面，再经 ScreenToClient、去黑边、缩放、钳位，`LiSendMousePositionEvent` 使用有效参考宽高。普通鼠标绝对模式基于客户区光标坐标。每代只用一种坐标来源。按键和高精度滚轮走 MouseButton/HighResScroll/HighResHScroll，避免重复 WM_MOUSE 路径。

专用消息线程运行 `WH_KEYBOARD_LL`。用 VK、scan code、LLKHF_EXTENDED/UP/INJECTED、物理按下集和 QPC 区分左右、重复、AltGr 与小键盘。只在本串流前台且被授权的捕获状态截获系统键。其他事件 CallNextHookEx。禁止钩子中网络、磁盘、等待锁或记录打字内容。低级钩子为唯一键盘转发源，Raw keyboard 如启用仅作状态校对。`LiSendKeyboardEvent2` 使用 Win32 VK、KEY_ACTION_DOWN/UP 和实际 MODIFIER_*，扩展位保留。Win、Alt+Tab、Alt+F4 由 capture_system_keys 策略决定。无法拦截时按失焦处理。禁止在其他应用/安全桌面继续截键。Ctrl+Alt 作为本地保留组合时，远端同组合通过条内命令或改绑发送。

**SAS 边界。** Win32 Hook 不能拦截物理 Ctrl+Alt+Del，SendInput 也不能合成 SAS。保留本机安全序列。条内“发送 Ctrl+Alt+Del”或独立可配置非保留组合，经 daemon 的受权 `/p2p/v1/system/hotkey` 发给对端，绑定有效控制会话、目标、nonce、审计与速率限制。仅在目标允许软件 SAS 的受信服务内调用系统 sas.dll 的 SendSAS(FALSE)。该函数无成功返回值，显示“已请求”，用目标 UI 状态单独验收。现有 `remote_input.rs:173–235` 会尝试改 SoftwareSASGeneration，3.0 删除运行时改策略，策略拒绝时明确不可用。不模拟 UAC 同意，不绕过登录。

**物理与远端状态分离。** reducer 仅接收排序后的事件，持有 `physical_down, forwarded_down, suppressed_until_up, pending_prefix, menu_depth, focus_family, epoch, tap_candidate`。hook 依据原子捕获标志立即阻断后续转发，窗口线程负责 ClipCursor、焦点和可见性，单一发送者按序发包。状态迁移先关闸、增代、丢旧移动/按下、按逆序释放所有确已发送的键和鼠标按钮并将手柄归零。释放队列有预留槽，不能因拥塞丢 key-up。物理仍按住的键隔离到真实 up，禁止自动重放。断链时本地立即还权，对端在断连或输入租约到期清空注入态。恢复 Captured 只接受新 down。

| 当前 | 事件和守卫 | 下一态和不可省略的副作用 |
|---|---|---|
| 启动 / LocalReleased | 前台首帧且用户已发起连接，或用户在视频有效区单击 | Captured。仅首次授权自动捕获。重新捕获时消费整次点击含 up，恢复画布焦点、ClipCursor 有效区、相对模式隐藏光标 |
| Captured | LCtrl 与 LAlt 任一顺序齐按，或匹配自定义 hold，首个满足的物理 down | BarPeekHold。立即关闸、取消双击候选、执行中和、ClipCursor(NULL)、ReleaseCapture、显示本地光标、显示并聚焦顶部条，无长按计时或动画等待 |
| BarPeekHold | 未开菜单，hold 任一成员 up | 同一事件回 Captured，隐藏条、画布焦点、重算裁剪。仍按着的另一成员进入 suppressed，不能漏到主机 |
| BarPeekHold | 打开菜单、弹出选择器或条内确认层 | BarMenuLocked。menu_depth 从 0 到 1，保留本地焦点。重复打开不同子菜单递增 |
| BarMenuLocked | hold 松开、重新按下或子菜单关闭后仍有父菜单 | 保持 BarMenuLocked，更新按键和深度，永不转发。Esc 一次只退一层 |
| BarMenuLocked | 最后一层选择/取消/外点关闭 | 若窗口族仍前台且 hold 仍成立则 BarPeekHold，否则前台回 Captured，失焦回 LocalReleased。消费关闭点击及其 up。选择“释放”优先进入 LocalReleased |
| Captured | 合法双击 LCtrl，或自定义 release | LocalReleased。中和、解除裁剪和捕获、显示光标、取消菜单，完全让出本地桌面，不强制最小化，不在获得焦点时自动抢回 |
| LocalReleased | 仅切回焦点、经过窗口、点击标题栏/黑边，或再次按热键 | 状态不变，正常本地输入。仅明确点击画布可以恢复 |
| 任意活动态 | 外部失焦、WM_ACTIVATEAPP(FALSE)、最小化、会话锁定、钩子异常、切屏失败 | LocalReleased。立即取消前缀和点击计时，执行一次清理。内部菜单焦点迁移不能误判为失焦 |
| 任意态 | 断流、销毁、接管 | Stopping。清理一次，撤销 Hook/RawInput 注册和拖放，停止震动，恢复系统光标计数及独占状态 |

**同时间优先级**　关停/失焦 > 显式释放 > 菜单开关 > hold 边沿 > 双击 > 普通转发。同一物理序号只消费一次。开菜单先锁再处理释放，原生嵌套消息泵也走同一个 reducer。

**双击和保留键。** 沿用 350 ms 窗口和 250 ms 冷却，定义为第一次 down 至第二次 down ≤350 ms，两次按住各 20…180 ms，第一次 up 到第二次 down ≥30 ms，在第二个合格 up 触发。虚拟时间，边界包含。重复 down 不计，间隔小于 30 ms 取消候选。中间其他键、按鼠标、滚轮、手柄动作、失焦、换绑、触发 hold 均取消。左右 Ctrl 不混算，AltGr 合成 Ctrl 不得触发。默认仅保留 LCtrl 和 LAlt 作为待决前缀，组合被识别时吞掉本地手势。普通 Ctrl+C、Alt+Tab 等在第一枚非手势键 down 前立即补发修饰键。独按超 180 ms 恢复普通按下，之后才凑齐 hold 时中和已发键。短按单 Ctrl 在候选超时或非手势输入到来时补一对，第二按已进入窗口则等其 up 或 180 ms 超时。短按单 Alt 无候选时松开即补发。双击识别会延后孤立 Ctrl，设置中明示并允许改绑。拒绝 SAS、冲突、空键集及无法区分的前缀。旧显式热键保留为选项，新安装默认 LCtrl+LAlt 和双击 LCtrl。

**手柄。** XInputGetState 轮询 4 槽，支持时用 Windows.Gaming.Input 的 GamepadAdded/Removed/GetCurrentReading 作为替代后端，同一实体只选一个后端。4 ms 起始周期，新状态和心跳分开，死区、扳机、左右摇杆、换键和 activeGamepadMask 逐项映射。LiSendControllerArrivalEvent 后 LiSendMultiControllerEvent，热拔先中和再移除位。连接回调 rumble/trigger rumble 异步转 XInputSetState 或 Gamepad.Vibration，从 u16 到规范化振幅，断开/失焦立即归零，过期代丢弃。后台手柄设置不得越过 Bar 或 LocalReleased 的输入隔离。

### 2.7 窗口和拖放

- 窗口模式记忆 WINDOWPLACEMENT、style/exstyle、monitor、DPI 和实际客户区。Windowed 用 WS_OVERLAPPEDWINDOW、AdjustWindowRectExForDpi 计算 1280×720、1600×900、1920×1080、WorkArea 或 Auto，超工作区按比例缩小。Borderless 用 WS_POPUP 和 rcMonitor。Exclusive 先 FindClosestMatchingMode1，串行 ResizeTarget/SetFullscreenState(TRUE,output) 并在状态变化后 ResizeBuffers，用 GetFullscreenState 验证。退出先 SetFullscreenState(FALSE,NULL)，再还原样式、SWP_FRAMECHANGED 与位置。独占不可用时明确标出无边框回退。窗口线程投递切换，不在消息泵内等待渲染线程。消息泵保持可响应，切换不重连、不重复启动 worker。跨屏换 LUID 时必须重建设备。独占真实模式切换可能短暂黑屏，不能承诺零毫秒。
- 视频 HWND 所在线程是 STA，OleInitialize、RegisterDragDrop(IDropTarget)、RevokeDragDrop、OleUninitialize 成对。优先 OLE CF_HDROP/TYMED_HGLOBAL，DragEnter/Over 只判格式和覆盖层，Leave/Drop 清覆盖。备用 DragAcceptFiles + WM_DROPFILES，互斥启用。WM 路径对 HDROP 执行 DragQueryFileW 和一次 DragFinish。OLE 锁定/解锁后 ReleaseStgMedium，绝不对其重复 DragFinish。不跨线程借用 STGMEDIUM 或裸 IDataObject。
- Drop 只复制限量路径或可转移的自有缓冲，建议 ≤256 项、≤1 MiB/批，拒绝虚拟流和阻塞式延迟数据源。OLE 若支持 IDataObjectAsyncCapability，按 StartOperation、COM marshal、后台 GetData、EndOperation 路径处理。未知 provider 可能阻塞 GetData，因此拖放线程和视频渲染线程必须分离。无法安全在预算内提取时拒绝，不在回调递归枚举、stat、哈希、压缩、请求网络或等待队列。bounded try_send 容量 32 批，满则 DROPEFFECT_NONE 并提示，无静默丢单。
- 工作线程校验路径、源用户读权限、长路径/Unicode、设备路径、ADS、UNC 策略、重解析点、目录环和代号。禁止以服务身份扩大读取范围。目标取投放时不可变的 device_id，切换后不重定向。复用 `POST /v1/drop` 的 DropRequest{paths,target_device_id:Some(id),active_host_hint:None}、bearer 和 DropAcceptedResponse 的 batch_id/transfer_ids。扩展幂等 drop_id，处理重试、取消、队列进度与 `virtual_tar/path_guard`。捕获/菜单与投放竞争时先中和，取消后依据焦点回原态或 LocalReleased，禁止将本地拖放鼠标事件发送远端。
- 完成后无外部播放器、Qt、SDL 依赖、Qt 配置补丁、外部窗口枚举、日志和旧图标。UI、预览、任务栏、Alt+Tab、崩溃提示、窗口类、托盘及帮助均使用本产品标识。

## 3. 轨道 H · 被控端源码集成

### 3.1 工具与可复现构建

[0.4.6 构建说明](https://github.com/ClassicOldSong/Apollo/blob/0cd32abaaa141d262477d039ac447b38fe99c394/docs/building.md#L74) 指向 MSYS2 UCRT64。`cmake/compile_definitions/windows.cmake` 设置 windres、-static、libssp.a、libstdc++.a、libwinpthread.a、libssl.a 等，`dependencies/windows.cmake` 要求 libMinHook.a。直接 `cl + Ninja` 不能消费这组 GNU 编译/链接假设。采用独立 UCRT64 shell 和 Ninja，MSVC 只承担主应用、桥和 PE 审计，跨进程协议隔离 C++ ABI。Windows 路线使用已有 nv-codec-headers、NVAPI、驱动运行库和 oneVPL，未见必需 CUDA Toolkit、Clang 或 host vcpkg 的 Windows 构建依据。

1. 后续将 [MSYS2 基础归档](https://github.com/msys2/msys2-installer/releases/download/2026-12-16/msys2-base-x86_64-20261216.tar.xz) 解到 `B\msys64`。发布 SHA-256 `4fc0648206189b7a97146dcd52ab305e26f64475910d7933f2e905d3d5c2b702`。仅进程设置 MSYSTEM=UCRT64、CHERE_INVOKING=1、HOME/TMP/TEMP 为 B 下路径，启动其 usr/bin/bash.exe -l，核对 `which gcc cmake ninja windres pkg-config` 全在该根。不得混入 Git Bash/VS link 或写全局 PATH。
2. 初次完整更新 pacman -Syu，要求退出重开时重新进入同一 B 根完成升级。用签名校验和固定包缓存保存包文件、数据库快照及 `pacman -Q`，二次构建从冻结快照恢复。包索引此时有 GCC 16.2.0-9、CMake 4.5.2-1、Ninja 1.13.2-1、MinHook 1.3.4-2、libvpl 2.17.0-1、curl-winssl 8.24.0-1、OpenSSL 4.1.1-3、opus 1.6.1-2，**尚未证明这套滚动包与旧版源兼容**。MinHook 区分大小写，onevpl 和 nlohmann_json 是虚拟包。上游要求 Boost 1.88.0 EXACT，优先预置对应源码并校验上游指定 hash，FetchContent 置 B。本机 Node 存在，默认 CMake 配置强制找 npm，不能用 NPM_OFFLINE=ON 假装关闭 Web UI。

```bash
set -euo pipefail
B=/f/moondrop-build-cache
export HOME="$B/msys-home" TMPDIR="$B/tmp" TEMP="$B/tmp" TMP="$B/tmp"
export npm_config_cache="$B/npm-cache"
pacman -S --needed git mingw-w64-ucrt-x86_64-{toolchain,cmake,ninja,pkgconf,cppwinrt,curl-winssl,MinHook,miniupnpc,libvpl,openssl,opus,nlohmann-json}
git clone --no-checkout https://github.com/ClassicOldSong/Apollo.git "$B/apollo-src"
git -C "$B/apollo-src" checkout --detach 0cd32abaaa141d262477d039ac447b38fe99c394
git -C "$B/apollo-src" submodule update --init --recursive
git -C "$B/apollo-src" submodule status --recursive
```

3. 在该副本应用下表的可审查补丁，`git apply --check` 先过。禁止跟踪浮动分支或覆盖子模块。记录依赖树，额外核对 ViGEmClient `8d71f6740ffff4671cdadbca255ce528e3cd3fef`、libdisplaydevice `a0674741ec9a5eea335cddc0e7002b9f50782909`、nv-codec-headers `22441b505d9d9afc1e3002290820909846c24bdc`。`third-party/build-deps/dist/Windows-AMD64/lib` 必须含 libavcodec、libavutil、libcbs、libswscale、libhdr10plus、libSvtAv1Enc、libx264、libx265 的 .a。默认路径由 CMAKE_SYSTEM_PROCESSOR 生成，配置前断言 AMD64，必要时修正该路径拼法。勿随意传 FFMPEG_PREPARED_BINARIES，手动分支会改变库列表。
4. CMake 4 旧 policy 问题先用 `-DCMAKE_POLICY_VERSION_MINIMUM=3.5`，失败则在同一根用已核实版本的独立 CMake 3.31.6 并显式绑定 UCRT64 gcc/g++/windres。检查 `gcc -print-file-name=libssp.a` 是否为真实文件、pkg-config --static、MinHook 归档、OpenSSL API 和 zlib 闭包。缺失时锁回兼容的完整 UCRT64 仓库快照或按构建日志修复 target 依赖，不跳过链接/安全检查。以下针对应用补丁后的构建，保留内部逻辑 target 名，在 CMake 设置 OUTPUT_NAME 后只生成产品文件。

```bash
O="$B/build/capture/x64-Release"
cmake -S "$B/apollo-src" -B "$O" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ -DCMAKE_RC_COMPILER=windres \
  -DBUILD_TESTS=OFF -DBUILD_DOCS=OFF -DBUILD_WERROR=OFF \
  -DSUNSHINE_ENABLE_TRAY=OFF -DSUNSHINE_CONFIGURE_ONLY=OFF \
  -DSUNSHINE_PUBLISHER_NAME=MoonDrop -DSUNSHINE_ASSETS_DIR=assets \
  -DPROJECT_ICON_PATH=F:/moondrop-build-cache/deps/branding/MoonDrop.ico \
  -DFETCHCONTENT_BASE_DIR=F:/moondrop-build-cache/build/capture/third-party \
  -DCMAKE_INSTALL_PREFIX=F:/moondrop-build-cache/stage/capture
cmake --build "$O" --target sunshine --parallel 4
```

只从构建结果按白名单挑选 `moondrop-capture.exe`、已验证运行时依赖（现场有 zlib1.dll，实际以 import/加载结果为准）、必要 shaders、净化后的 apps.json 和授权资源。拒收 tools、web、上游 installer、上游卸载器、独立托盘和服务脚本。开发机可另建 BUILD_TESTS=ON 树跑上游可用测试。版本化补丁与上游源码材料不得混入产品打包脚本或测试扫描的安装载荷。

### 3.2 白标补丁清单

| 上游文件 | 必做修改与验证 |
|---|---|
| `CMakeLists.txt`、`cmake/prep/build_version.cmake`、`cmake/targets/common.cmake:4,55–69`、`cmake/compile_definitions/windows.cmake:24,37–49` | 产品项目名 MoonDrop，版本从受控 3.0.0 构建输入生成，保留 CMake 内部目标，`set_target_properties(sunshine PROPERTIES OUTPUT_NAME "moondrop-capture")`。删 tools 子目录、web-ui ALL、find_program(NPM REQUIRED) 和旧 packaging include 的产品依赖。原版不存在通用关闭 web-ui 的开关。改后无 npm/NSIS 要求 |
| `src/platform/windows/windows.rc` | ProductName=MoonDrop、FileDescription=MoonDrop 捕获引擎、InternalName=moondrop-capture、OriginalFilename=moondrop-capture.exe、FILEVERSION/PRODUCTVERSION=3,0,0,0，使用获准厂商名、真实版权和图标。原 LegalCopyright 指向上游 URL，须合法处理。用签名前后 PE 资源和实际证书核验 |
| `src/platform/windows/misc.cpp:129–132,1799`、`src/config.cpp:547–596,1211–1244` | appdata() 改 SHGetKnownFolderPath(FOLDERID_ProgramData) + MoonDrop\capture。配置 capture.conf、state.json、apps.json、credentials、logs\capture.log 与 display_device.state 全部在该 ACL 根。只读 assets 相对已验证映像根。改旧配置键为 host_name，fallback=MoonDrop，显式 file_state/file_apps/pkey/cert/log_path，禁止回写 Program Files |
| `src/nvhttp.cpp:453,900–990`、`src/network.cpp:204–224`、`src/platform/windows/publish.cpp:109–117` | root.hostname、空设备名、显示器友好名、应用列表和 mDNS instance 使用 MoonDrop，冲突加短设备别名。保留真实可解析的 SRV target、`_nvstream._tcp.local`、独立 uniqueid、协议 appversion=7.1.431.-1、GfeVersion=3.23.0.74、SCM 位值。设备发现默认按策略开关，检查所有 TXT/SRV 和错误回包 |
| `src/confighttp.cpp:1509–1564`、`src/main.cpp:398` | 原 `server.config.address=net::af_to_any_address_string(...)` 改为字面 IPv4 `127.0.0.1`，不用 localhost 或 ::。origin_web_ui_allowed=pc 仅作附加检查。删静态前端、首跑向导、浏览器跳转、公开密码重置、任意命令与更新入口。只保留服务所需 API、严格 Host/Origin、无 CORS、短期认证和 TLS 固定，建议服务独占 mTLS，非授权本地进程也应失败 |
| `daemon/src/apollo_ctrl.rs`、`transfer_server.rs`、`state.rs` | 重命名为 capture 控制层，保留所需 login、pin、clients/list/update/unpair/disconnect、apps、apps/close、config 的最小字段，不暴露任意 URL 或配置代理。迁移旧 Basic/登录凭据为每机随机密钥，DPAPI+ACL，禁用不校验证书的 HTTP 客户端。旧 P2P 路径只在必须兼容的版本化 wire adapter 中出现 |
| `src/process.cpp`、`src/platform/windows/*`、`src/main.cpp`、assets | 去独立服务安装/自启/自重启、外部启动器、旧日志前缀、环境变量、崩溃弹窗、旧网页链接、旧图标和默认应用。保留桌面和虚拟桌面。额外应用按用户白名单并在对应普通用户令牌下启动。迁移的 prep/server command 禁止以 SYSTEM 执行 |

管理 TCP 47990 仅 loopback。对端 NVHTTP 47989、HTTPS 47984、RTSP 48010/TCP、视频 47998/控制 47999/音频 48000 UDP 来自 base=47989 和偏移 0/−5/+21/+9/+10/+11。实际绑定及协商端口另作抓取验证。默认不新增 48002/48010 UDP 或任意端口规则。3.0 双端设置 lan_encryption_mode=2、wan_encryption_mode=2，核验 RTSP 协商结果。upnp 关闭，address_family=both 按实际策略启用。网络层只开放所需接口和受信地址，发现使用 UDP 5353 时单独限定范围。控制管理 API 与媒体监听不可混为一谈。

### 3.3 开机、锁屏和工作进程

1. 安装目标只有一个产品 SCM 项 `MoonDropService`，自动启动，签名映像 `"…\MoonDrop.exe" run --service --config "…\daemon.toml"`，服务身份 LocalSystem，名为“MoonDrop 后台服务”。Session 0 监管，不在其中截屏。使用服务控制回调接受 STOP、SHUTDOWN、SESSIONCHANGE，事件排队后立即返回。启动先载入上次仍有效的授权和网络，再以 `WTSGetActiveConsoleSessionId` 解析活动控制台，0xFFFFFFFF 时等待，绝不硬写 Session 1，也不能等到 WTSQueryUserToken 成功才支持登录屏。
2. 参考 [上游服务源码](https://github.com/ClassicOldSong/Apollo/blob/0cd32abaaa141d262477d039ac447b38fe99c394/tools/sunshinesvc.cpp#L94) 的受信服务模型。服务只为已固定、验签、ACL 保护的捕获映像复制自身主令牌，指定目标 TokenSessionId，使用 CreateEnvironmentBlock、STARTUPINFOEXW、`winsta0\default`、CreateProcessAsUserW。最小权限、明确 applicationName 和只读工作目录，禁止从任意用户输入指定程序、参数或 DLL。使用挂起创建、Job Object KILL_ON_JOB_CLOSE、成功入 Job 再恢复，失败收回子进程。受限命名管道校验 PID、session、服务 SID 和每代随机挑战。禁止从 Winlogon 窃取令牌、进程注入或跨会话继承普通句柄。
3. 优先 `capture=ddx`，按 `display_base.cpp` 现有桌面同步点，在无窗口/无 Hook 的专用捕获线程用 OpenInputDesktop、SetThreadDesktop。安全桌面访问仅限系统授予权限。Winlogon 是控制台会话内的桌面。检测切换、DXGI_ERROR_ACCESS_LOST/ACCESS_DENIED 或输出移除时先释放已取得帧和 Duplication 引用，再重新绑定受允许的输入桌面、枚举输出、DuplicateOutput1/Output 并请求 IDR。禁止把最后一张旧用户画面暴露给新会话。WGC 仅作已登录用户桌面降级，不承诺安全桌面。无权限显示“安全桌面不可用”，禁止黑屏假在线。
4. 只有已显式授权的无人值守设备可在锁屏前接续该能力。登录前禁止任意应用、剪贴板、文件浏览与 shell。有效控制许可、配对和 Windows 自身凭据各自验证。LOCK/UNLOCK 触发桌面重绑，LOGON/LOGOFF/CONSOLE_CONNECT/DISCONNECT 重新核对 SID、session 和授权，快切、RDP 与物理控制台冲突时只服务指定控制台，先撤销旧代再起新代，数量始终 ≤1。虚拟屏丢失先恢复显示状态再尝试重开。
5. 状态 WaitingConsole → Starting → Ready → Streaming → Rebinding/Draining → Stopped/Faulted。每代 15 s 内报告 PID、映像 hash、session、管理口认证、输出枚举、编码能力及首张有效帧。无显示器单列 NoOutput。崩溃退避 1/2/5/15/30 s，60 s 内五次触发熔断，文件通道保持工作。停机向管道发 Drain，等待 5 s，超时只终止所属 Job。撤销设备、吊销证书或切换账户先断流。此设计仍需真实冷启动与锁屏验证。

### 3.4 驱动与存量迁移

| 组件 | 本机只读证据 | 安装决策 |
|---|---|---|
| SudoVDA | INF 为 UMDF 2.25、IddCx0102，DriverVer 07/14/2025,1.10.9.289，硬件 ID `root\sudomaker\sudovda`。DLL 和 catalog 在本机 Valid，签发者及主题均为 CN=sudovda@su.mk。证书指纹 `3C918FC73525AD8B1521B6DB26B71F694277CC49` 已在本机 Root 和 TrustedPublisher。原 install.bat 会添加这两个信任并移除旧节点 | 属于用户态显示驱动。禁止照跑原批处理、偷偷增加全机受信根、改 INF/CAT、开启测试签名或关 Secure Boot。优先复用兼容且已受信的原包。干净机仅部署策略本已信任且获准再分发的原签名包。缺少信任链则阻断该功能和完整发行门，需有效供应商签名包或组织预先批准的信任部署 |
| ViGEmBus | 卸载项 1.22.0，`ViGEmBus.sys` Valid，Microsoft Windows Hardware Compatibility Publisher。已登记驱动服务 | [官方 1.22.0 发行文件](https://github.com/nefarius/ViGEmBus/releases/download/v1.22.0/ViGEmBus_1.22.0_x64_x86_arm64.exe) 需锁来源、实际 SHA-256、供应商签名和再分发权。保留原驱动标识，优先检测已安装版本。上游安装程序参数从现有 engine.rs:535–555 取 `/exenoui /qn /norestart`，需干净机验证静默和返回码 |

现场 SHA-256 对照值仅作取证基线，不自动构成分发白名单。

```text
SudoVDA.dll    47EE263CB5DE9382C6630A2D7F3DAFEC4A49419F953BEEC869CA5DD0C460FF63
sudovda.cat    2F9189DE5604BEC9D86F51640CC540639E394D9AD0F8E689129375E95F2D22F8
ViGEmBus.sys   B6D6FA5CA8334368FC366A3E78552EFB74EEF657061371B2DE407AA158B0A11C
```

安装事务先验签（WinVerifyTrust、catalog 成员校验、适用时 signtool verify /kp），核验设备版本、接口和历史所有权。对已受信的虚拟屏包用 SetupAPI 枚举对应硬件 ID，缺节点才用 SetupDiCreateDeviceInfo/SetupDiSetDeviceRegistryProperty/SPDRP_HARDWAREID/DIF_REGISTERDEVICE 或获准签名 nefconc 创建，随后 `pnputil.exe /add-driver "<受信根>\SudoVDA.inf" /install`。仅复制 INF 到 Driver Store 不会创建根设备。驱动设备状态用 SetupDi、CM_Get_DevNode_Status、QueryDisplayConfig、实际创建/撤销虚拟屏和手柄反馈验收。0 后还要验证可用，3010/1641 标记待重启，禁止主动强制重启。其他码回滚。复用和共享驱动不得跟随产品卸载。驱动注册/ARP 保持供应商身份，不能伪装成本产品签名。

**升级事务，限未来获准的隔离测试机。** 扫描 32/64 位卸载注册表、SCM ImagePath、安装收据、文件签名/哈希、规范化目录、链接目标、端口和正在使用的设备。把发现、来源、计划、备份哈希、补偿动作写入 ACL 受限事务日志。禁止通配结束进程或按名称递归删目录。

1. **准备**　核验产品 .moondrop-install 收据与历史清单。识别两个旧版守护服务名、旧 UI、根目录/嵌套运行时、独立 Apollo、应急 MSI、旧防火墙和快捷方式。已明确纳入本次迁移的独立 Apollo 自动迁移。非本产品管理且没有明确迁移归属的独立软件保持原状。归属不明、活跃会话或端口占用阻断全迁移，给出可诊断原因。现场独立 Sunshine 不能跟随 Apollo 被停用。
2. **备份**　排空传输和串流，保存原服务启动方式、规则、ACL、软件包恢复来源、设备身份、证书、配对客户端、应用、显示状态及用户设置。使用加密快照并验证可还原，不复制未知可执行文件。继承 `engine.rs` 的 normalize/heal/preserves 与 profile 合并语义，保留自定义编码参数、客户端权限和 UUID，忽略旧明文管理登录并轮换。旧机密失效时要求重新配对，禁止开放未配对控制。
3. **暂存**　先准备新清单并离线验证，停止已确认归属的旧服务，切换至新 worker，在端口不冲突时做管理、配对、串流和驱动健康检查。旧卸载器存在副作用时，在切换前用快照模拟并落实可回滚路径。禁止任意执行注册表字符串。现场 Apollo 的 UninstallString 仅为 `"C:\Program Files\Apollo\Uninstall.exe"`，未见 QuietUninstallString。`/S` 仅是 NSIS 候选，必须先验证该版本静默、等待完成、返回码、不会破坏共享驱动。遇不符合的卸载器用受审查的逐项所有权迁移器，不执行未知参数。
4. **提交**　健康后自动卸载已归属旧组件。RustDesk 只按已验证 ProductCode 调用 MSI 静默卸载，现场 GUID `{1954B9E4-C410-4545-8D2C-24D931CC6472}` 不是全版本常量。清理产品旧服务、ARP、快捷方式、规则、运行时、日志/缓存、历史备份及配置残留。再次核验驱动未被旧卸载器移除，必要时按已审查路径修复。扫描 Program Files、ProgramData、产品自有用户目录和重启后状态。所有权外文件不碰。迁移匹配可用历史收据、规范化条目标识摘要和签名映像哈希，扫描结果保留原始证据，禁止用字符串混淆规避品牌门。
5. 任一步失败先关闭新代，按日志逆序恢复旧配置、服务、规则、驱动及数据，核对哈希并报告。模拟断电后按事务号重入，二次运行零重复服务/设备/卸载。未确认健康不删除最后可恢复副本。过回滚窗口按授权清除受限快照，旧运行时不可留在新产品目录。

## 4. 轨道 T · 内置双模式应急终端

### 4.1 旧功能移除和界面

- 移除 `installer/src/payload.rs` 的 RUSTDESK、stage 分支和 MSI 测试预期，`engine.rs` 的 rustdesk()、机器脚本启停、`gui.rs:332` 的附加安装勾选、lib.rs 的 include_rescue 和 skip 参数、打包数组、静默帮助、进度、错误和预览。禁止只用隐藏开关保留下载或启动逻辑。
- 删除 core 中 launch_rustdesk、rustdesk_id/path、allow_rustdesk_rescue、ConnectMode::RustDesk，清理 daemon 的 launcher/desktop_win/host_probe/coord_client/ipc_server/state/proxy_bypass 和 UI 的 app/win32_overlay/preview、devices/settings/dropzone/apn_guide 中的菜单、热键、状态、代理例外及退路文案。检查 `moondrop-coord/src/{routes,db,schema.sql,sync}` 和数据库迁移。先让旧字段可缺省、停止下发及收集，再迁移表并移除旧索引和缓存。旧协议互操作仅限实际必需的版本兼容输入。旧语义请求返回 Unsupported，不触发进程。
- `views/devices.rs::device_menu` 的「··· → 应急终端」打开同进程独立 viewport，标题「MoonDrop · 应急终端 · 设备别名」。顶部月相、设备名、连接状态、所选路径/延迟，分段切换「设备终端」「SSH」，右侧重连/关闭。默认设备终端，下拉 PowerShell/CMD，显示运行用户和授权状态。SSH 展开地址、端口、用户名、密码/私钥文件、主机指纹和“保存到此 Windows 用户”。连接时禁切模式，确认断开后清屏。暗底 #131126、浅色文字、紫色焦点环、状态附文字、可缩放等宽字体和 CJK fallback，支持框选、Ctrl+Shift+C/V、搜索和键盘导航。多行粘贴先预览确认。终端获得焦点前必须退出串流输入捕获。

### 4.2 默认模式的边界与协议

**免输 SSH 密码以预先授权为前提。** UI 默认选择此模式，主机能力默认关闭，按设备、账户、控制端身份和 Windows SID 单独启用并可撤销。服务在启动前再次检查 allow_terminal、绑定身份、交互用户和本地策略。默认只允许已经登录的获准标准用户。无用户、锁屏、SID 变化、家庭/组织策略拒绝时明确不可用，不把预登录捕获权限转为命令行权限。若后续确需无人值守 shell，必须单独评审专用受限账号和凭据托管。文件、串流、控制台授权不可互相继承。

1. 本机 IPC 增 `POST /v1/devices/{id}/terminal/sessions` 和 DELETE 关闭，bearer 后再绑定本地用户会话。流数据走随机一次性管道，ACL 仅允许发起用户和服务，PIPE_REJECT_REMOTE_CLIENTS，验证客户端 PID/会话和一次性口令。不能通过 URL、剪贴板或进程参数传秘钥。UI 从不持有主机 SYSTEM token。
2. coord 新增 `POST /tickets/terminal`，验证同账号有效设备、能力开关、控制端设备证明和源/目标绑定。独立 audience、签名域和类型 TerminalTicketV1，字段有 account_id、source_device_id、target_device_id、scope=terminal.open、target_sid_ref、shell 枚举、session_id、iat、exp、nonce 和源设备公钥 ID。按现有 Ed25519 设施签发，≤60 s 开通时限，主机验证签名、时钟、策略、源设备所有权证明、当前吊销代和原子单次消费。主机挑战绑定本次 TLS 会话，拒绝跨连接重放。严禁复用 `verify_ticket_str` 的普通 transfer/HMAC fallback。协调端不可用且无有效授权时只显示 SSH 选项，不自动发送凭据。
3. 保留原 `moondrop-quic-v1` 文件协议。建议在相同 UDP 29876 上协商独立 ALPN `moondrop-terminal-v1`，在 Quinn 连接 TLS 协商后按 ALPN 分派，绝不先解成 QuicStreamHeader。复用 pinned TLS 1.3 和路由、禁 0-RTT，单终端独占双向 stream。UDP 不可达且尚未开通时才用同端口 TCP 的固定证书 HTTP/2 `POST /p2p/v2/terminal` 全双工请求/响应 body，要求 h2，独立 body 限流、写侧 flush、双向并行。不得静默转明文或 Web 管理口。已发 Open 后连接丢失先查 session 状态，禁止自动重发 shell 命令。
4. 首包服务端 Challenge，客户端 Open（票据、证明、列/行、枚举 shell），服务端 Ready 或 Denied 后才准字节流。帧头固定 `u8 version=1 | u8 type | u16 flags=0 | u32 length | u64 seq`，多字节网络序，length 仅指 payload。每方向 seq 从 0 严格递增。01 Challenge、02 Open、03 Ready、04 Denied、10 Stdin、11 Output、12 Resize、13 Exit、14 Close、15 Ping、16 Pong、17 Error（均十六进制）。控制帧用 UTF-8 JSON ≤16 KiB，Resize 为两枚大端 u16，列 2…500、行 1…300。Stdin/Output 为 ≤64 KiB 原始字节。拒绝越界、半帧 EOF、未知标志、错序和未授权输入。每方向队列上限 1 MiB，保留控制槽，背压不丢字节。写阻塞 10 s 报错收尾。
5. 建议 1 用户每目标 ≤2 会话，心跳 10 s，30 s 无应答释放，闲置 15 min、最长 8 h，策略撤销、锁屏、用户退出、吊销、网络断开触发销毁。认证过期按会话租约重验，不以刷新重放 Open。日志只存去敏化会话 ID、主体、路由类型、开始/结束、结果码和流量计数，严禁记录命令、回显、密码、密钥、令牌或会话转储。

### 4.3 Windows ConPTY 与 VT 渲染

[微软参考](https://learn.microsoft.com/windows/console/creating-a-pseudoconsole-session) 与本机 `consoleapi.h:322–341`。windows 0.61.3 按模块启用 Win32_System_Console、Threading、Pipes、IO、JobObjects、Environment、RemoteDesktop、Security、Security_Cryptography、Storage_FileSystem。由服务在已授权普通交互用户会话发起同一签名 MoonDrop.exe 的受限代理，亦可由该用户已有的可信代理接管。双向管道验证服务身份与会话。服务不直接执行 shell。使用非提升的用户主令牌。核验 SID、完整性级别和登录会话，禁止 `elevate_console_token`、跨 Session 0 继承句柄或 SYSTEM 回退。

1. 代理创建两对适用于同步读写的管道。输入读端和输出写端交 `CreatePseudoConsole(COORD{X:cols,Y:rows},inRead,outWrite,0)`。代理保留反向端。关闭多余副本。专用写线程、读线程及异步网络桥分离。启动即持续排空输出，禁止在 UI 线程 ReadFile。
2. 两次 InitializeProcThreadAttributeList 获取空间并初始化，UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,HPCON)，STARTUPINFOEXW.cb 设置正确。CreateProcessW 使用 EXTENDED_STARTUPINFO_PRESENT、CREATE_UNICODE_ENVIRONMENT、CREATE_SUSPENDED，bInheritHandles=FALSE，固定系统路径 `System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile` 或 `System32\cmd.exe /D`。明确 applicationName、可写 UTF-16 命令行、安全工作目录。禁止远端传任意 exe/启动参数。绑定 kill-on-close Job 后 ResumeThread，错误分支释放所有资源。DeleteProcThreadAttributeList 与分配内存成对。
3. ResizePseudoConsole 按最新有效网格合并，16 ms 最多一次。Shell 自然退出先排空最后字节，发送 Exit{code} 再 FIN。取消时停止输入、关闭输入写端，保持输出排空线程，独立线程 ClosePseudoConsole，避免旧系统同步关闭死锁。超时 3 s 只终止该 Job，解除阻塞、join、关闭进程/线程/管道/Job。HPCON 只用 ClosePseudoConsole 一次。所有阶段可取消，所有失败路径可重入。
4. `vte::Parser` 跨帧持续解析，Perform 驱动主/备用屏幕、cursor、scroll region、wrap、SGR 16/256/真彩、CSI 清除/定位、DEC 光标、alt screen、bracketed paste、CR/LF/BS/TAB。UTF-8 分片、CJK 双宽、组合字符、emoji 和 surrogate 由增量解码与字形簇布局处理。独立滚动回溯限制 10,000 行且 ≤16 MiB，OSC/DCS ≤4 KiB，超限只丢对应控制序列且回到 ground。禁用 OSC 52、未授权外链、动态标题和本地命令执行。渲染仅刷新脏行，输入按终端模式编码，Ctrl+C 交 0x03，复制另用组合键。模式切换销毁旧解析状态、输入队列与敏感缓冲。

### 4.4 SSH 模式

```toml
russh = { version = "=0.67.1", default-features = false, features = ["ring","cipher-aes-ctr","cipher-aes-gcm","key-ecdsa","key-rsa","key-encryption"] }
vte = "=0.15.0"
unicode-width = "=0.2.3"
```

- UI 在用户进程直接用 russh，默认端口 22，校验 1…65535。候选是所选设备已认证目录中的 global IPv6、同网段 LAN IPv4、目标 mesh IP。去重、排除 unspecified、组播、无作用域 link-local 与无关地址，IPv6 用 SocketAddr，显示 `[v6]:22`。按优先级间隔 250 ms 有界 TCP 探测，单路 2 s、总体 5 s。选同优先级低 RTT，取消其余连接。可见手工覆盖优先。仅连接超时/拒绝可切换，密钥变化、用户名错误、认证失败不得换 IP 静默重试。
- `client::connect_stream` + Handler::check_server_key 检查 PublicKeyOrCertificate。主机映射按 device_id+port 及经验证的地址别名，首次显示 SHA-256 指纹、算法、目标，需要独立核对并确认，未确认不发密码。密钥变化强制阻断，明确人工重新信任，禁止示例中的无条件 true。关闭弱算法、agent/X11/端口转发及任意远端转发请求。
- 密码用 authenticate_password。文件用 `russh::keys::load_secret_key` 和 `PrivateKeyWithHashAlg::new`，RSA 用 best_supported_rsa_hash，authenticate_publickey 后检查 success。channel_open_session → request_pty("xterm-256color", cols, rows, …) → request_shell，检查请求响应。双向处理 data/extended_data/window_change/exit_status/eof/close，输出送同一 VT 引擎。一次失败不自动降级密码，不向协调站提交 SSH 凭据。
- 默认不保存。勾选后用用户范围 CryptProtectData/CryptUnprotectData + CRYPTPROTECT_UI_FORBIDDEN，禁 LOCAL_MACHINE。按 Windows SID、设备、端口、认证模式隔离。加密记录含用户名、密码或私钥路径，私钥仍在用户所选文件，口令仅按明确选择存储。文件 DACL 限用户，写入原子替换，密文损坏、切换用户、权限下降均关闭自动填充。删除设备、退出账号/忘记凭据可清除，临时字节用 zeroize，日志、剪贴板历史、预览不出现凭据。

## 5. 轨道 B · 零品牌泄漏矩阵

禁词不区分大小写，覆盖 `Moonlight|Apollo|Sunshine|EasyTier|RustDesk`，并单独禁止 Qt6 运行时、旧独立播放器、旧应急入口和旧网络工具。范围包含本产品生成、安装、保留、迁移后仍管理或显示的所有内容。审核用的上游源码、测试输入、独立 QA 脚本、本规范和证据不能打包。产品打包脚本本身在范围内。专用干净机要求绝对零命中。另设共存机，先对独立安装取证，要求其文件、键、服务和权限前后不变，不得拿共存机替代全机零命中证明。

| ID / 表面 | 采集方式 | PASS 的精确断言。任一不满足即 FAIL |
|---|---|---|
| B01 任务管理器、进程、命令行、模块 | Toolhelp、QueryFullProcessImageNameW、GetProcessId/ProcessIdToSessionId、ETW 进程启动和模块事件、PE version | 产品应用/服务/终端代理为 MoonDrop.exe，捕获为 moondrop-capture.exe，其他只允许清单中的系统 shell/console 等预期子项。零旧命名短命子进程、旧路径、Qt6/旧播放器模块。无令牌/PIN 参数。只看最后一次进程列表不合格 |
| B02 SCM、计划任务、自启 | EnumServicesStatusExW/QueryServiceConfigW、sc.exe qc/qfailure、Services 注册表、Task Scheduler COM、Run/Startup | 产品仅 MoonDropService，显示名、说明、ImagePath、引号、账户、启动与恢复策略匹配。无旧独立服务、无重复自启，驱动另按签名清单核验 |
| B03 Program Files、程序数据、用户数据 | 递归文件名/内容/文件版本、ACL、符号链接、重解析、待重启删除项 | 产品安装根仅签名清单，捕获数据在 ProgramData\MoonDrop\capture，用户数据在产品用户根。旧目录、.bak、.setup、portable、Qt 插件、便携日志、缓存、旧网络目录全无。投放用户文件不属于程序内容，不读取个人数据 |
| B04 设置→已安装应用、控制面板、更新卸载 | HKLM/HKCU 32/64 位 Uninstall 及图标、Publisher、QuietUninstallString | 每机产品条目 MoonDrop 3.0.0 仅一个，指向存在且已签名的卸载入口，无旧独立条目。共享驱动 ARP 保留真实合法身份 |
| B05 开始菜单、桌面、任务栏、托盘、通知 | KnownFolder 用户和公共目录，WScript.Shell/IShellLinkW 只读目标、参数、图标、描述，AppUserModelID、通知来源 | 产品链接名称 MoonDrop，目标/图标为已验证映像。按安装选项 0 或 1 个桌面入口，无空白、残留或跳转旧程序 |
| B06 窗口与 UI | EnumWindows/GetWindowTextW、类名、WM_GETICON、UIA、egui 可访问文本导出、OCR、人工图标对照 | 主窗、流窗、控制条、菜单、终端、托盘、设置、错误/确认、帮助、多语言、加载/断线/崩溃和卸载画面均零禁词，标题和图标与批准基准一致。旧“备用应急通道”入口为零 |
| B07 网卡、网络状态、局域网发现 | GetAdaptersAddresses、GetIfEntry2、NLA、DNS-SD 报文、NVHTTP XML 和应用清单 | 本产品活跃虚拟网卡恰好一个 alias=MoonDrop，GUID 稳定。无 et_N 别名残留。mDNS instance、TXT、服务器 hostname、应用展示和虚拟屏设备别名零泄漏。协议字段值与人类可读标签分检 |
| B08 日志与配置 | 受限测试档案的文件名、轮转/崩溃记录、事件提供程序、注册表值、IPC DTO 和诊断导出 | 配置、键名、可见 JSON、URL、日志类别和错误均无旧品牌、无 PIN/密码/私钥/token。无 Moonlight.log 或 Moonlight-*.log。人工诱发初始化失败和退出后重扫 |
| B09 防火墙、监听、互斥体与管道 | INetFwPolicy2.Rules、GetExtendedTcpTable/GetExtendedUdpTable、服务 owner PID、对象名清单 | 规则组 MoonDrop，绑定准确映像和配置端口。TCP 47990 只在 127.0.0.1 且认证有效，::、0.0.0.0、外部 IPv4/6 均不可用。无旧 15888、无旧组/规则、无泛放行。启动网卡后重扫 |
| B10 安装器和包 | stub、签名后 SFX、中央目录、嵌套归档、解包后全部文件、bundle_defaults、清单、GUI、CLI --help、静默日志 | 清单逐字节/hash/签名对应，无旧安装包、隐藏开关、勾选项、下载 fallback、旧自解压器和旧脚本。零额外文件、重名/大小写冲突和目录穿越 |
| B11 PE、品牌资源 | dumpbin /headers /imports /dependents、VERSIONINFO 全语言、manifest、RT_ICON/GROUP_ICON、字符串表、RCDATA、PDB 路径、Authenticode | ProductName=MoonDrop、OriginalFilename/内部名和 3.0.0 资源匹配，UI asInvoker、正式 setup requireAdministrator，发行不带 PDB 或含旧品牌的构建路径。核验签名之后再扫 |
| B12 打包源码与遗留钩子 | scripts/windows 全部、嵌入 machine.ps1、build.rs、发行工作流、资源清单、实际 UI 文案导出 | 文件名、原文、注释、AST 字符串与常量拼接、残留下载和命令目标零命中。不得把扫描器/禁词表复制进产品脚本目录。安装、升级、修复、卸载重启后分别复验 |

### 5.1 审计脚本契约

未来 QA 入口 `qa/windows/Assert-BrandClean.ps1`，本阶段仅在此文档内定义。**只允许两类逐条例外**。第一类是法定原样保留且已核验发行者、catalog/内核策略、签名和精确文件 SHA-256 的第三方内核驱动文件。第二类是已证明不可修改且对用户不可见的内部线上协议兼容字段，必须由协议往返测试关联具体字段、方向、二进制偏移及字节范围。两类均需全路径、构建哈希、精确字节、审核理由和期限。目录、DLL 通配、签名程序整包、上游日志、调试路径、脚本文案、图标、迁移字符串和“第三方组件”均不得豁免。SudoVDA 为 UMDF，不能按内核文件豁免。内核文件名若现于 UI 也不能豁免该 UI。

下面是可保存为独立 QA 脚本的**只读扫描核心**。输入树由独立验收器预先生成，默认无例外。`Inventory` 是同次 run 的去敏化 JSON，包含 `runId`、`surfaces`（每项 id、complete、records 字符串数组）、`files`（绝对 path 和 sha256）。每个表面必须有记录，零结果用含计数的记录。`Root` 传入解包树、原始 setup/PE 和脚本的父目录、资源/可见文本导出目录，不能传整个工作区。每个根只能含待验文件。此核心自身不生成系统快照、不解析压缩数据、不批准例外。完整门还必须执行下方采集、解包和独立复核。

```powershell
param(
  [Parameter(Mandatory=$true)][string[]]$Root,
  [Parameter(Mandatory=$true)][string]$Inventory,
  [Parameter(Mandatory=$true)][string]$RunId
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$bad = '(?i)moonlight|apollo|sunshine|easytier|rustdesk|Qt6[\w.-]*\.dll|备用应急通道'
$hits = [Collections.Generic.List[object]]::new()
function Test-BrandText([string]$source,[string]$value,[string]$encoding,[long]$baseOffset,[int]$stride) {
  foreach ($m in [regex]::Matches($value,$bad)) {
    $hits.Add([pscustomobject]@{source=$source;encoding=$encoding;offset=($baseOffset+$m.Index*$stride);token=$m.Value})
  }
}
$report = Get-Content -LiteralPath $Inventory -Raw -Encoding UTF8 | ConvertFrom-Json
if ($report.runId -cne $RunId) { throw '快照批次不匹配' }
foreach ($n in 1..12) {
  $id = 'B{0:D2}' -f $n
  $part = @($report.surfaces | Where-Object { $_.id -ceq $id })
  if ($part.Count -ne 1 -or $part[0].complete -ne $true -or @($part[0].records).Count -eq 0) { throw "缺少表面 $id" }
  foreach ($v in $part[0].records) {
    if ([string]::IsNullOrWhiteSpace([string]$v)) { throw "空记录 $id" }
    Test-BrandText $id ([string]$v) 'surface' 0 1
  }
}
$expected = @{}
foreach ($row in $report.files) {
  if ($expected.ContainsKey($row.path)) { throw '重复路径' }
  $expected.Add($row.path,$row.sha256)
}
$total = 0
foreach ($r in $Root) {
  $dir = Get-Item -Force -LiteralPath $r
  if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "无效根 $r" }
  $count = 0
  foreach ($f in Get-ChildItem -LiteralPath $r -Force -Recurse) {
    $p = $f.FullName
    if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "重解析点 $p" }
    Test-BrandText $p $f.Name 'name' 0 1
    if ($f.PSIsContainer) { continue }
    $count++; $total++
    if (!$expected.ContainsKey($p) -or (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash -ne $expected[$p]) { throw "清单不符 $p" }
    $expected.Remove($p)
    $stream = [IO.File]::OpenRead($p)
    try {
      $buf = [byte[]]::new(1048576+512)
      $carry = 0
      while (($len = $stream.Read($buf,$carry,1048576)) -gt 0) {
        $used = $carry+$len
        $origin = $stream.Position-$used
        Test-BrandText $p ([Text.Encoding]::ASCII.GetString($buf,0,$used)) 'ascii' $origin 1
        foreach ($i in 0,1) {
          $even = ($used-$i) -band (-2)
          if ($even -gt 0) {
            Test-BrandText $p ([Text.Encoding]::Unicode.GetString($buf,$i,$even)) 'utf16le' ($origin+$i) 2
            Test-BrandText $p ([Text.Encoding]::BigEndianUnicode.GetString($buf,$i,$even)) 'utf16be' ($origin+$i) 2
          }
        }
        $carry = [Math]::Min(512,$used)
        [Array]::Copy($buf,$used-$carry,$buf,0,$carry)
      }
    } finally { $stream.Dispose() }
    if ($f.Extension -match '^\.(ps1|psm1|psd1|toml|json|manifest|xml|txt|rs|yml|yaml|ini|conf|log|html|js|rc)$') {
      $raw = [IO.File]::ReadAllText($p,[Text.UTF8Encoding]::new($false,$true))
      $norm = $raw.Normalize([Text.NormalizationForm]::FormKC) -replace '\p{Cf}',''
      Test-BrandText $p $norm 'normalized' 0 1
      if ($f.Extension -match '^\.(ps1|psm1|psd1)$') {
        $tok=$null; $err=$null
        $ast=[Management.Automation.Language.Parser]::ParseInput($raw,[ref]$tok,[ref]$err)
        if ($err.Count) { throw "PowerShell 解析失败 $p" }
        $strings=$ast.FindAll({param($a) $a -is [Management.Automation.Language.StringConstantExpressionAst] -or $a -is [Management.Automation.Language.ExpandableStringExpressionAst]},$true)
        foreach ($str in $strings) { Test-BrandText $p $str.Value 'ast' $str.Extent.StartOffset 1 }
        $joined = $norm -replace '[''"\s+()`]',''
        Test-BrandText $p $joined 'joined' 0 1
      }
    }
  }
  if ($count -eq 0) { throw "空扫描根 $r" }
}
if ($total -eq 0 -or $expected.Count) { throw '清单未覆盖' }
if ($hits.Count) {
  $hits | Sort-Object source,encoding,offset,token -Unique | ConvertTo-Json -Depth 5
  exit 1
}
[pscustomobject]@{runId=$RunId;files=$total;surfaces=12;hits=0} | ConvertTo-Json
exit 0
```

**完整门的执行顺序**

1. 从干净快照开始，独立采集器按 B01–12 在安装前、安装后、首用、配对中、断流、卸载重启后生成 Inventory。每条 records 是可审查的实际文本或结构化记录转义后的完整字符串，另存运行时间、授权、证据路径和采集器版本。使用 Windows API、注册表、sc.exe、签名检查、Shell COM、INetFwPolicy2 和进程事件。禁止调用 WMI/CIM cmdlet。拒绝自报 complete 而缺少原始证据、采集异常、空表、重复项或旧批次。
2. 先验 PE 签名，定位 SFX 的 ZIP 中央目录和签名区域，分别扫描原始映像、stub、条目名、解压文件、manifest、PE 资源和可信最终清单。使用 .NET ZipArchive/受控归档读取器在 B 下独立展开，按 magic 而非扩展名识别嵌套 ZIP/CAB/MSI/自解压包。逐项校验路径、压缩比、总量、CRC/hash 与深度（建议 4 层、2 GiB、10,000 项，超出阻断），拒绝 traversal/ADS/重名/重解析、加密、不可识别或未扫描的容器。签名追加后须用真实安装器读取器再次验证 ZIP 偏移。不运行未知载荷。
3. 捕获运行时 UI 文案目录、可访问性树、OCR 和图标基准，做 UTF-8/UTF-16、NFKC、去零宽、XML/JSON 实体与资源解码。脚本只静态解析，不 Evaluate。常量拼接、格式化、别名、内嵌 Base64 和解压脚本用受限常量折叠器复核，动态未解析的启动/下载目标一律 FAIL。不可用编码或压缩藏词。二进制路径采用 remap-path-prefix、可重复构建和源码级修正，不能删签名或盲改 PE 字节。
4. 核心调用示例 `& .\qa\windows\Assert-BrandClean.ps1 -Root @("$E\unpacked","$E\raw","$E\resources","$E\packaging") -Inventory "$E\inventory.json" -RunId $run`。检查进程状态及 JSON。未捕获异常为审计失败。核心保守报告全部原始命中。独立的最终裁决器逐个核对已签审核表，只能对上述两类的精确范围销项。无证据、过期、未用表项、改一字节、同词另一个偏移、原始命中无对应记录都失败。其他表面的命中不得投影为 wire 例外。最终 JSON 必含 total、raw_hits、approved_driver、approved_wire、unapproved=0、integrity_errors=0 和逐条证据。默认空表，非零原始命中禁止直接宣布 PASS。
5. 在 B 的合成副本中逐个注入禁词（每个品牌 × ASCII/UTF-8/UTF-16LE 两种对齐/BE/跨 1 MiB 边界/大小写混合/AST 拼接/嵌套 ZIP/快捷方式参数/窗口标题/翻译/PE version/日志/服务描述/规则组）。每个样本必须得到预期来源和非零退出。另测合法 wire 精确例外、伪造签名/路径、漏收窗口、ZIP 炸弹、不可读目录。无污染基准必须 0。扫描器本身若漏检一例即整门失败。

## 6. Gemini Helium (High) 独立 QA 执行规约

### 6.1 门禁顺序与执行环境

QA 从交付的只读源码快照、锁文件和包哈希独立复现。不给实现者的自测直接记 PASS。测试名为后续实现必须提供的目标契约。当前仓库已有命令与新增目标分列。每个里程碑重跑 G0、G1、既有回归、当期专门门、此前所有已交付专门门及该次构建的变更面审计。完整 G7、G8 为发布前必过。对尚未交付的未来能力记录 NOT_DUE，禁止算入通过数。每次新包重做签名后扫描。开发与 QA 不共用构建树或可写证据目录。

| 里程碑 | 本次新增门 | 通过条件 |
|---|---|---|
| M0 基线 | G0 环境与证据、G1 当前构建和存量回归 | 核对版本、锁、隔离和旧缺陷快照。旧品牌作为应检出的阳性基准，不能报告为 3.0 干净发行 |
| M1 组网 | G2 | U-M、I-M、断网和重载，组网子进程/旧规则/旧目录为零，真实中继版本未知则生产互通子项 BLOCKED |
| M2 播放 | G3 | U-P/U-K/U-A/U-D、I-P/I-D，单窗口和 GPU 分层验收。旧播放器全部清除 |
| M3 捕获 | G4 | U-H、I-H、控制台生命周期、严格本机管理、驱动与旧安装迁移。预登录必须实机证据 |
| M4 终端 | G5 | U-T、I-T、权限反例、双栈 SSH 和旧应急全链清理 |
| M5 集成 | G6 | 全屏幕非提权 GPU 预览、输入控制、无障碍、真实双端串流与并发文件/终端 |
| RC 发行 | G7、G8 | U-B、I-B、B01–12、签名包全生命周期、资源长稳、许可闭环和冷启动。所有已适用门 100% PASS |

**测试层**

- L0 为无外网、无管理员、回环随机端口、合成账户/证书/时钟/显示器的 headless 测试。不能触碰真实目录、服务、驱动、用户配置、网络配置和生产协调站。必要的特权测试只允许在后续获准的可恢复隔离 Windows 虚机或专用实验机进行，虚拟磁盘和构建缓存置 B。本工作站两个 Program Files 目录和远端机器始终只读。本轮不运行这些测试。
- L1 为标准用户交互桌面，真实 GPU、真实音频端点与设备。L2 为独立可回滚安装机，含干净 Secure Boot、已有驱动、受控旧版和第三方共存四种镜像。L3 为获准隔离的双端/中继兼容环境。WARP、静态截图、离线 mock 或 RDP 画面不可代替 L1/L2 的物理验收。无法取得条件标为 BLOCKED，不标 PASS 或“跳过即通过”。
- run_id 由 UTC 时间、快照摘要前 12 位及随机后缀生成。单测伪时钟固定起点，随机序列种子 0x4D443330。所有网络夹具绑定 loopback 或隔离交换机，证书仅测试期有效。每用例重建临时用户数据根，关闭代理/遥测，拦截公网出口，确保测试不会误调真实主机。禁止 WMI/CIM cmdlet，禁止测试时自动修改本机安装。
- QA 自行记录实际执行器标识、OS、编译器、GPU LUID/驱动/EDID、音频周期、显示模式/颜色、权限、二进制 SHA-256、配置摘要、开始结束时间、命令与退出码。无法验证实际执行模型时记录未知，不能由指定名称推定已运行。每例只有 PASS、FAIL、BLOCKED、NOT_DUE，缺日志、未运行、过滤成 0、超时、崩溃或未经说明的 ignored 均不能过门。

### 6.2 G0/G1 · 可执行基线

先确认 0.4 的进程环境已设置且构建根为 B，QA 单独指定 `CARGO_TARGET_DIR=B\qa-target\<run>`。在交付物含完整 Cargo.lock 后运行。若需下载，首次 `cargo fetch --locked` 限定 B 下 CARGO_HOME，保存来源锁，再置 CARGO_NET_OFFLINE=true。后续准备 Windows 构建依赖也必须在 B。命令按行保存 stdout/stderr，非零退出立即阻断。

```powershell
$ErrorActionPreference='Stop'
$run = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + (Get-FileHash Cargo.lock).Hash.Substring(0,12) + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$E = Join-Path $B "evidence\$run"
$env:CARGO_TARGET_DIR=Join-Path $B "qa-target\$run"
[void][IO.Directory]::CreateDirectory($E)
foreach ($dir in $env:TEMP,$env:TMP,$env:CARGO_HOME,$env:CARGO_TARGET_DIR,$E) {
  if (![IO.Path]::GetFullPath($dir).StartsWith('F:\moondrop-build-cache\',[StringComparison]::OrdinalIgnoreCase)) { throw '缓存目录越界' }
}
$before=(Get-FileHash Cargo.lock).Hash
function Invoke-MoonDropGate([string]$id,[string]$program,[string[]]$arguments) {
  & $program @arguments *> (Join-Path $E "$id.log")
  $code=$LASTEXITCODE
  if ($code -ne 0) { throw "$id 退出码 $code" }
}
Invoke-MoonDropGate '01-rust' rustc @('-vV')
Invoke-MoonDropGate '02-fetch' cargo @('fetch','--locked')
$env:CARGO_NET_OFFLINE='true'
Invoke-MoonDropGate '03-graph' cargo @('metadata','--locked','--format-version','1')
Invoke-MoonDropGate '04-fmt' cargo @('fmt','--all','--','--check')
Invoke-MoonDropGate '05-clippy' cargo @('clippy','--workspace','--all-targets','--','-D','warnings')
Invoke-MoonDropGate '06-tests' cargo @('test','--workspace')
Invoke-MoonDropGate '07-release' cargo @('build','--locked','--release','--workspace')
Invoke-MoonDropGate '08-list' cargo @('test','--locked','--workspace','--','--list')
if ((Get-FileHash Cargo.lock).Hash -ne $before) { throw '锁文件漂移' }
```

等价硬门必须含 `cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`，不允许 RUSTFLAGS 压警告。补 `cargo test --locked --workspace --release` 及 `cargo tree -d`、`cargo tree --workspace -e features`。记录依赖锁、Git clean/源文件摘要和新增 unsafe 审计。C/C++ 项目执行独立 ABI、静态分析、MSVC /W4 /WX 自有桥、上游警告审查及未解析导入检查。核对 SDK 二进制架构、调试符号路径、有效签名、运行时依赖、DLL 搜索路径，防止开发机 PATH 掩盖漏打包。

**必须保持的现有基线**　`cargo test --locked -p moondrop-daemon --test e2e --test install_config`、`cargo test --locked -p moondrop-ui --test ipc`、`cargo test --locked -p moondrop-coord --test deployment --test api --test cli`、`cargo test --locked -p moondrop-core --test archive --test crypto`。覆盖固定证书 h2、QUIC 共享盘、SSE、同名冲突、断续传 409、取消清临时文件、Unicode tar、配对占用/接管/解除、证书轮换、权限撤销、断网文件票据、双站故障转移。替换旧外部程序测试必须保留等效用户行为断言，禁止单纯删掉失败测试。

**新增测试目标契约**　下面每行对应一个 integration test 文件或 harness。实际交付缺少目标立即失败。收集 `-- --list` 与版本化 case manifest 比对 ID 和数量，预期断言反例也必须出现。真实硬件/安装门由外部 QA runner 在对应隔离层执行，不把需要提升的安装动作放进普通 cargo test。

```powershell
cargo test --locked -p moondrop-mesh --test mesh_loopback -- --test-threads=1
cargo test --locked -p moondrop-player --test native_session --test input_sequences --test drop_queue -- --test-threads=1
cargo test --locked -p moondrop-daemon --test capture_supervisor --test terminal_transport -- --test-threads=1
cargo test --locked -p moondrop-terminal --test conpty_roundtrip --test ssh_loopback --test vt_golden -- --test-threads=1
cargo test --locked -p moondrop-installer --test manifest_v3 --test upgrade_transaction -- --test-threads=1
```

### 6.3 单元测试矩阵

每个 ID 至少一个同名可检索测试组。时间由注入 clock 驱动，异步命令和 Win32/COM 适配器用 fake 记录完整调用顺序、参数、计数与资源归还。每组再覆盖失败注入和关闭竞态。

| ID | 输入/动作 | 必须断言 |
|---|---|---|
| U-M01 | 两站 20/10、重复地址、IPv6 字面量、无地址、空 URI、异常 flags，序列化再用上游 loader 解析 | 优先级与 UDP/TCP 顺序、地址和身份不变，dev_name 精确，压缩 None，p2p_only 两分支，0 个 RPC 监听，日志不含秘密 |
| U-M02 | 本机未就绪、仅信令、目标直连、异跳、切换 default_conn、已关闭 conn、缺 stats、延迟优先 | Unknown/DirectP2p/Relayed 分类正确。12345 μs→12.345 ms，0.025→2.5%，无样本显示未知，不把目标以外延迟当目标延迟 |
| U-M03 | 1.5 s 超时、2/3 s 缓存边界、18 s 内零节点、连续两次可信零、物理网卡变化、同配置、坏配置、logout | 失败快照不触发零节点重启，最多一代 Ready。成功变更先停后启，失败回滚一次，吊销后永不恢复旧密钥 |
| U-K01 | t=0 左 Ctrl↓，40 左 Alt↓，65 左 Alt↑，90 左 Ctrl↑，及反序、长按、右侧键、AltGr | 正序状态 Captured→BarPeekHold→Captured。第 40 ms 即关闸并释放裁剪，第 65 ms 恢复，同组合无泄漏。右侧/AltGr 不误触 |
| U-K02 | hold→开二级菜单→松开→Esc→最后关闭。另一组关闭时持续 hold。同序号开菜单和松键 | 深度 2→1 仍 Locked，0 时分别回 Captured 或 Peek。菜单命令一次，关闭点击从未发往对端 |
| U-K03 | 两个 50 ms 短按，第二 down 在 349/350/351 ms，分别测时长 19/20/180/181、间隔 29/30 和冷却 249/250 | 符合全部边界才在第二 up 进入 LocalReleased。重复 down、三击、方向反转、Ctrl+C、鼠标和换绑不误触。冷却后需先明确重捕获 |
| U-K04 | 键 W、Shift、鼠标左键、摇杆非零，随后 hold/外部失焦/断线/窗口销毁/发送队列已满 | 每个已发 down 有且仅有对应 up 或断线端中和记录。重复 cleanup 不重复释放。手柄和震动归零，裁剪为空，光标恢复，重入不补发旧按键 |
| U-K05 | LocalReleased 时点击标题、黑边、画布。Win、Alt+Tab、右 Ctrl、主/小键盘 Enter、合成 SAS 命令被拒 | 仅画布一次重捕获，点击和抬起均被消费。VK/扩展位准确。物理 SAS 未被截获，策略值未变化 |
| U-K06 | RawInput ±65535、负屏坐标、125/150/200% DPI、黑边、横滚轮、手柄 0/3 插拔和重复后端 | 相对分段和精确，绝对映射误差 ≤1 源像素，滚轮符号准确，手柄不重复，掩码和震动路由正确 |
| U-K07 | 10,000 条随机序列，每条 100 个 down/up、重复、失焦、切换、菜单和关闭事件 | 每一步检查门闸、焦点、裁剪、菜单深度和 forwarded_down 不变量，失败保留种子和最小事件序列 |
| U-P01 | 表 2.3 所有 SCM 位单独/组合、无交集、主机假报、AV1 两组不同掩码、HDR10 缺输出支持 | 选中 VIDEO_FORMAT 唯一合法。严格模式具名失败，自动模式明确记录降级，SDR 10 bit 不开启 PQ |
| U-P02 | 601/709/2020、有限/全范围、NV12/P010/AYUV/Y410/三平面条纹、奇数裁剪、红蓝色块 | 比对双精度 CPU 参考，SDR 各通道最大误差 ≤2/255，HDR 编码域 ≤4/1023。444 单像素交错不合并。UV 和位对齐无反转 |
| U-P03 | HDR 元数据零/上下界、显示器跨屏、颜色切换、TEARING 不支持、独占切换 | 单位、主色和白点正确，回 SDR 清 metadata，独占无 tearing 标志，换链前引用归零 |
| U-P04 | 空/截断/超长 DECODE_UNIT、错序、EAGAIN、坏 IDR、slice=0/非零、队列积压、cancel | 每个 handle Complete 恰一次，错误请求 IDR，帧按 fence 回收，旧代不 Present，无悬挂引用 |
| U-P05 | 对每个设备/纹理/SRV/VP/链创建、ResizeBuffers、Present、Stop 注入失败 | HRESULT 分类、恢复次数、Release 顺序、窗口和剪裁复原。先销毁后重入无 double free、无死锁 |
| U-A01 | 48 kHz 立体声 5/10/20 ms、丢包、环绕、满/空、不同终端格式、设备失效 | 240/480/960 frames 每声道，PLC 和 SILENT 数量正确。无越界、非有限样本、左右混乱、旧代回声 |
| U-A02 | mute_on_focus_loss×audio_on_host 四组，内部菜单、外部应用、重新聚焦和改默认输出 | localAudioPlayMode 只随 host 选项，内部不误静音，外部静音在下一可写周期生效，旧 PCM 不回放 |
| U-D01 | OLE 和 WM 各投文件+文件夹、多语言、长路径、256/257 项、回调异常 | 路径保持顺序，目标不可漂移，每批只入队一次，DragFinish/ReleaseStgMedium 各按来源恰一次 |
| U-D02 | 队列 32/33、daemon 阻塞 5 s、目录环、链接换目标、UNC/ADS、取消和重复确认 | 满载明确拒绝，回调线程文件元数据、网络和递归调用数均 0，目标未授权或越界写入为 0，重试不重复建单 |

| U-H01 | 活动 session 0xFFFFFFFF→3→锁屏→解锁→快切 5→注销，PID 复用和迟到回报 | 0 或 1 个有效 worker、从不在 0、路径白名单、旧 Job 已回收、旧用户画面和输入不可见 |
| U-H02 | 创建令牌/环境/进程/Job/管道各点失败，心跳中断、连续崩溃、停止超时 | 失败不恢复未绑定进程，退避与熔断准确，句柄/权限归还，传输和终端仍按权限服务 |
| U-H03 | 管理地址覆盖、127.0.0.1 未授权客户端、伪造 Origin、越权 config、旧字段、错误证书 | 只监听固定地址，拒绝所有越权写入，禁命令和任意路径，认证错误不泄露详情 |
| U-T01 | UTF-8 每字节切分、组合字、中文双宽、emoji、SGR 颜色、CSI、备用屏、覆盖/清行、回车换行 | 比对网格 JSON 的字符簇、宽度、属性、光标、滚动区与快照。逐块与整块解析等价 |
| U-T02 | 超长 OSC/DCS、OSC 52、控制字符、非法 UTF-8、滚动 100,000 行、多行粘贴 | 无本机剪贴板/窗口标题修改，无外部命令，超限可恢复，内存受限，粘贴需要确认 |
| U-T03 | 帧长 0、边界、+1、乱序、半包、重复 Open、SID 变更、普通文件票据、过期/注销/错误目标、权限撤销 | 无效输入拒绝且 shell 创建次数 0，已开会话销毁，禁止明文与自动横向降级 |
| U-T04 | SSH IPv6 超时→LAN 拒绝→mesh 成功。IPv6 key 变化。错误密码/带口令私钥。用户切换 | 仅链路失败允许改路，密钥验证前无凭据发送，认证错误只尝试一次，另一 SID 无法解密，日志不含凭据 |
| U-T05 | CreatePseudoConsole、属性列表、进程、Job、读写、resize、关闭的每处错误和多次 Close | 资源归零，顺序先停入流再排出流，主进程未挂，孤儿 shell=0 |
| U-B01 | 全新包、丢 DLL、额外 MSI/ZIP、错签名、重复条目、穿越、大小写碰撞、压缩超限 | 仅精确清单可 stage，认证失败时无产品落盘、服务注册或安装启动 |
| U-B02 | 旧布局/新布局、已接管和第三方独立软件、受损 state、旧用户配置、证书轮换、盘满 | 已确认归属可自动迁移，第三方指纹不变，保留用户配置与身份，失败可回滚，二次升级幂等 |
| U-B03 | 驱动已新/兼容/无信任/受损/待重启、卸载器退出 0/3010/1641/其他 | 不降级、不添加信任根、不修改测试签名设置。重启待验不报成功，复用驱动卸载后仍可用 |
| U-B04 | 5.1 的阴阳性样本集、打包脚本 AST 解析错误、清单遗漏、失效例外 | 每个命中和退出码都与独立预期匹配，零容忍漏检和全局白名单 |

### 6.4 G2–G5 · 回环与系统集成

**I-M / G2**

- M1 在独立子测试进程加载同一库，`no_tun=true`、回环地址、随机端口、合成网络身份，禁公网 STUN/UPnP。建立 A、B 两个节点，15 s 内互相可见，交换 100 个带序号回环消息，校验节点、路由和时间桶。不同 secret 的 C 不能交换业务数据。停掉 A，B 看到离线，再停 B，原端口可重绑，连续 100 轮。测试夹具自身不生成组网 EXE。
- M2 隔离机启用真实 TUN，验证命名/IP/GUID、普通/管理员网络视图、IPv4 和 IPv6、接口冲突。落盘快照、服务子进程树、端口和防火墙前后差分。冷启动、休眠恢复、禁用/恢复物理接口、变更 DHCP、重载 50 次。全程无额外 CLI、15888 或残留别名。
- M3 对照 relay v2.7.1 和 v2.7.2，各测 UDP 优先、仅 TCP、直连、禁中继、显式允许中继、主站失联备站接续。用受控链路阻断直达，验证禁止时无视频流量，允许时 30 fps/配置上限、文件限速，恢复后直连设置未被覆写。每格用经认证 ping、64 MiB 哈希一致的传输和 ≥60 s 媒体样本，不能只看 peer list。记录 relay SHA/版本、白名单与命中证据，不连接真实云主机。上线前需由已授权环境提供实际版本和同等互通证据。

**I-P / G3**

- P1 Rust loopback fixture 实现 HTTP/HTTPS `/serverinfo → /pair → /applist → /launch 或 /resume → /cancel`，独立的控制管理 mock 接 PIN，记录脱敏事件顺序及挑战结果。正向用合成客户端/主机证书，负向测错误 pin、错误 ID、拒绝接管、重复配对、跨目标重定向、XML 超长、路径不匹配、旧 sessionUrl。禁止把所有 HTTP 固定成 200 就判通过。
- P2 运行真实 C 库与协议夹具。应答 OPTIONS、DESCRIBE/SDP、SETUP 音频/视频/控制、ANNOUNCE、PLAY，校验 CSeq、Session、端口、格式、corever 和实际加密模式。实现对应控制握手/keepalive、媒体 ping 和完整协议包头。发送可独立重放的合法 H.264/HEVC/AV1 参数集、关键帧、预测帧、Opus 左右声道脉冲、序号回卷。测试明文仅限隔离负例，正式正例必须包含协商加密。用本地生成的色条和时间码，校验解码 PTS、首帧像素/哈希及输出帧数。
- P3 注入乱序、重复、2% 可恢复丢包、连续丢关键帧、控制通道断开、认证失败、初始化中断、回调重入。FEC 可恢复组哈希一致，不可恢复组请求 IDR 后 2 s 内恢复或显式超时退出。任一流在 10 s 无首帧即失败。无图形会话可用独立软件参考 decoder 跑协议测试，不能给硬解项记通过。另以编译的真实捕获端双端对照，防止 mock 与客户端同错。
- P4 L1 以可控端点录制左右声道测试脉冲，检查实际端点采样率、引擎周期、初始延迟、环深分位数、焦点静音、设备拔插/切换和 A/V drift。无需改变系统音量。用测试接收端记录输入事件序号，核对热键、相对/绝对轴、键释放、四手柄、回传震动及丢焦归零。
- I-D 实际模拟 OLE IDataObject 和 WM_DROPFILES 两个互斥入口，从同权限 Explorer 向视频区拖单文件、目录、Unicode 混合批。夹具包含 10,000 个小文件，模拟慢盘、daemon 延迟、拒绝、取消、断点恢复。验证立即出现覆盖、离开不建单、有效投放恰好一个批次，最终目录树和 SHA-256 一致。文件引擎阻塞时渲染和输入均不被等待。记录回调 QPC 与线程 ID。

**I-H / G4**

- H1 两套构建分别核对目标名、递归子模块哈希、CMakeCache 编译器、构建日志和链接地图。必须无需外部运行目录也能启动。拒绝旧 Web 静态路由、错误 Host、跨源和无证书管理。用 TCP owner 表和测试接口分别查 127.0.0.1、::1、LAN、mesh。非 loopback 管理端口连通一次就失败。对端媒体端口按白名单实连，显示层、mDNS、NVHTTP、配对列表和虚拟屏实际名称逐一验收。
- H2 用 L2 实验机，在从未打开 UI 的冷启动下验证已授权对端看到实时登录屏、锁定/解锁、登录、注销、快速用户切换、RDP 冲突、休眠、UAC 安全桌面切换、显示器拔插和无头虚拟屏。每种至少 3 次，开机网络可用后 30 s 内 Ready，发起后 10 s 内出现可验证新帧，桌面转场 5 s 内恢复或受策略保护时明确受限。以实验账号和非敏感动态标识验证，禁止录制真实密码、替用户同意 UAC 或绕过本机认证。登录屏不可用即预登录目标失败。
- H3 终止实验 Job 中 worker、模拟端口冲突、配置损坏和服务 Stop，观察重启退避、旧代清除、原传输继续工作。核对 Session 0 没有 GUI、重复监听、跨会话输入或画面泄漏。驱动分别验证安装前未信任、合法已信任、已存在共享版本三组。负例应安全拒绝，不能以拒绝成功代替正常安装成功。

**I-T / G5**

- T1 在标准用户创建 80×24 ConPTY。CMD 输入 `echo MD_START_731`，PowerShell 输入 `Write-Output ('MD_' + (721+10))`，每种 shell 验证实际输出行，不能把回显的命令算作输出。用测试 helper 输出当前窗口尺寸、中文、分片 UTF-8、SGR、备用屏和无换行提示。resize 132×43 后读回实际尺寸，发 Ctrl+C 取消测试等待、`exit 37`，确认 Exit=37、EOF、句柄归还。另测 4 MiB 突发、慢读、进程树延伸、无响应关闭，各 50 轮。
- T2 本机两个测试 daemon + 测试 coord，完整签票、校验、QUIC 双向输入/输出，然后仅禁 UDP 验 h2。并发文件上传与终端各自有背压。普通文件票据、旧 HMAC、错误设备、伪造 SID、自签未 pin 证书、并发重放 100 次、0-RTT、撤权逐一测试。单次票据最多一个 Ready。锁定/撤销后 3 s 内 shell 和子进程归零。断网在心跳截止后 3 s 内归零。禁命令自动重放。
- T3 用仅 loopback 的 russh 测试服务绑定随机端口，同时测 IPv6/IPv4、模拟 mesh、密码/私钥及 key change、用户取消、认证失败、SSH 服务离线、拒绝 PTY、resize、EOF 和 exit status。抓取服务端认证次数，错误 key 必须 0 次凭据发送，错误密码不能向第二地址尝试。Windows 两个测试 SID 交叉验证 DPAPI。合成敏感标记在日志、指标、预览和未加密配置中的命中为零。
- T4 打开串流后进入终端、切换 SSH、退出和重新点击流窗，核对键盘从未双投。关闭捕获 worker 后两种终端按各自依赖工作。关闭目标 daemon 后设备终端明确断开，SSH 仅在独立服务可用且用户手选时连接。

### 6.5 G6 · 全屏幕预览与可交互验收

必须以未提权、非 Session 0、可见桌面和实体 GPU 执行。校验令牌完整性、进程实际使用适配器和 OpenGL renderer。使用测试数据和新建空目录，禁止触发真实连接、写用户配置或安装。现有入口如下，先确认已构建并只加载 B 下准备好的本次运行时。GUI 子系统进程通过 PowerShell 管道等待交互预览完成，采集真实退出码。

```powershell
$shots = Join-Path $E 'screens'
[void][IO.Directory]::CreateDirectory($shots)
$ui = Join-Path $env:CARGO_TARGET_DIR 'release\MoonDrop.exe'
& $ui --export-previews $shots | Out-Null
if ($LASTEXITCODE -ne 0) { throw '工作台预览失败' }
cargo run --locked --release -p moondrop-installer --example export_previews -- $shots
if ($LASTEXITCODE -ne 0) { throw '安装向导预览失败' }
```

导出器必须实际创建可绘制的交互窗口和后缓冲。若窗口初始隐藏导致无法 Present，QA 使用可见的交互式预览运行方式并保存前台证据，不能用空帧替代。正式安装器 manifest 要求提升，预览不运行正式安装器。现有 `gui.rs` 保存截图可能忽略写错误，退出 0 仍须独立核验文件。

| 组 | 必须出现的 PNG 基名，均加 .png |
|---|---|
| 已有工作台 | 00_icon_showcase、01_login、02_devices_workbench、03_devices_controlled、04_files_shared_space、05_files_transfers、06_settings_display、07_settings_diagnostics、08_floating_bar、09_apn_guide |
| 已有安装器 | 10_installer_welcome、11_installer_custom、12_installer_progress、13_installer_complete |
| 新增原生流窗 | 14_stream_windowed、15_stream_borderless、16_stream_exclusive、17_lunar_peek、18_lunar_menu_locked、19_local_released、20_drop_accept、21_drop_reject、22_stream_hdr、23_stream_recovery |
| 新增终端和关联状态 | 24_device_overflow、25_terminal_device、26_terminal_ssh_password、27_terminal_ssh_key、28_terminal_fingerprint、29_terminal_key_changed、30_terminal_denied、31_terminal_ansi、32_terminal_disconnected、33_settings_hotkeys |
| 交互分支 | 34_takeover_confirm、35_driver_blocked、36_upgrade_rollback、37_tray_menu、38_stream_statistics、39_terminal_resize |

- 3.0 将 14–39 接入同一预览清单，安装相关分支由 example 输出，原生流窗必须调用产品 D3D11 渲染路径，真实 Present 后才允许测试专用 GPU 读回。Glow 页面用 egui Screenshot。标明设备/链/格式/真实或模拟状态。HDR 同时交原始 10 位像素、metadata 和可审查 SDR 映射 PNG。没有真实 HDR 或独占证据时对应能力 BLOCKED。锁屏和 UAC 另通过隔离机可观察事件验收，不用预览代替。
- 每个 DPI 100/125/150/200% 一套，最低工作区 1280×720、常规 1920×1080、4K 和负坐标副屏，长设备名/中文/英文、空数据、忙碌和断网。基准每套精确 40 个合法 PNG。新增界面需同时扩展版本化屏幕清单。枚举全部导航、弹窗、折叠设置、托盘和错误状态，发现清单外可达页面就失败。每文件须本次创建、非空、可完整解码、分辨率匹配、非纯色，文字/图标/按钮区域无裁切重叠。
- 优先使用冻结时钟、固定 seed 的 golden。比较前只遮罩已登记的动态时间和光标，静态区域 SSIM ≥0.995，超过 8/255 的差异像素 ≤0.5%。核验必要文本、禁词、快捷键提示、对比度（正文 ≥4.5:1）、焦点顺序、Esc、点击区域、菜单不越工作区。无参考图时先由 QA 人工逐屏签收生成基准，不允许用本次结果自比。像素通过仍须用真实鼠标键盘逐一点击所有入口。
- 循环窗口→无边框→独占→窗口 100 次，另测 Alt+Tab、拔屏、DPI 热变、焦点跨窗口、手柄热拔和拖放中断。核对 GetWindowPlacement、GetClientRect、GetClipCursor、GetForegroundWindow、焦点节点、GetFullscreenState 与远端事件序列。禁止以窗口尺寸相同推定独占。

### 6.6 G7 · 发布包与迁移

1. 使用 0.4 约定的 F 盘 release 目录。先改掉脚本写死的 `target\release`，定义新参数 ReleaseRoot，打包时传 `-ReleaseRoot "$env:CARGO_TARGET_DIR\release" -BundleCacheDir "$B\stage\payload" -OutputExe "$E\raw\MoonDrop-Setup-x64.exe" -SkipBuild`，测试协调 URL 和证书 pin 从专用夹具提供。通过审核前不要在当前原脚本执行这条新契约。每个 PE 独立签名，追加 ZIP 后最后签外层。签名前后都要实际读取中央目录和资源。
2. 将 `MOONDROP_VERIFY_SETUP` 指向新产物。现有 `stage_selected_components_and_optional_release_artifact` 仍要求旧网络工具和播放器，先将预期切到新清单。后续运行下列检查，确认真实包分支被执行，并以独立解包器作交叉校验。

```powershell
$env:MOONDROP_VERIFY_SETUP=Join-Path $E 'raw\MoonDrop-Setup-x64.exe'
if (!(Test-Path -LiteralPath $env:MOONDROP_VERIFY_SETUP -PathType Leaf)) { throw '未提供正式包' }
cargo test --locked -p moondrop-installer --lib stage_selected_components_and_optional_release_artifact -- --nocapture
if ($LASTEXITCODE -ne 0) { throw '真实包分支失败' }
cargo test --locked -p moondrop-installer --test manifest_v3 -- --test-threads=1
if ($LASTEXITCODE -ne 0) { throw '清单测试失败' }
```

3. 发行清单至少有 path、size、sha256、架构、组件、签名、目标根、ACL、是否必需、升级/卸载所有权。内容为 MoonDrop.exe、moondrop-capture.exe、经核对 DLL 闭包、必要只读捕获资源、Wintun、获准驱动包、产品卸载入口/公共脚本和无机密 defaults。签名清单覆盖所有内层文件，外层另算摘要。缺文件、意外文件、错目录、旧缓存混入和旧脚本字符串为 FAIL。检查 UI 与服务模式均能在无开发 SDK 的干净机启动，命令帮助、错误日志、关闭后无残留进程。
4. **I-B 正向**，在隔离 L2 做全新交互安装、静默安装、修复安装、同版重复安装、旧版根目录布局、旧版嵌套布局、独立 Apollo 纳入迁移、已安装共享驱动、产品自带与独立应急客户端共存。每组先快照，再操作、重启、配对、串流、投放、终端、卸载、重启。升级保留原有身份、访问策略、目录和合法自定义设置。执行 `B01–12`，干净机全零，受控共存机无新增污染和非目标变化。
5. **I-B 破坏性场景仅在可丢弃快照**，在每个事务阶段注入写失败、端口冲突、签名错误、服务超时、进程占用、旧卸载器失败、驱动需重启、断电和卸载中断。发现冲突在提交前阻断，回滚后旧身份、服务、规则及配置一致，待重启项有明确记录。非目标程序、用户数据、共享驱动和系统信任库零变化。前后快照和恢复日志必须同时归档。
6. 扫描所有脚本、资源和载荷按 5.1 执行。旧版作为阳性样本不得误报干净。对比每次差分的新增规则、服务、进程和端口。发布门禁止交付旧品牌兼容 UI、隐藏开关或与发行不一致的测试包。

### 6.7 G8 · 性能、资源和稳定性

使用 Release、固定输入、无 CRT 调试堆、实体 GPU 和独立时钟。先热身 30 s，再采样每个声明支持的组合至少 120 s、重复三次，报告每次及最差值，不能以平均值掩盖失败。协议、解码、Present、显示分层计时。应用 QPC 与 C 库微秒钟校准，跨机时延用校准后的时间源或高帧率相机，同步误差记入报告。ETW/DXGI/PresentMon 及调试捕获仅在已授权实验环境启用，工具及 trace 均位于 B。

| 项目 | 阈值与证据 |
|---|---|
| 能力展开 | 表 2.3 有 H.264 两档、HEVC 四档、AV1 四档。10 个编码档 × 3 分辨率 × 4 刷新率，共 120 个基础请求。基础请求均测 SDR，4 个 10 位档各再测 12 个 HDR10 请求，合计 168 个协商用例。每格记录 host capability、decoder、DXGI format、实际色域、色度、链模式、Z0/Z1/S、结果及证据。所有格必须测试协商，所有宣称支持的格必须真机解码和显示。硬件缺口单列 BLOCKED，负向拒绝通过不代表正向支持。4K165、HDR10 和 444 各要有真机正向证据，若宣称组合能力要在同一会话验证 |
| Z0 真伪 | 抽 300 帧查看 GPU trace 和应用计数，解码 slice 直接进入 VP 或 shader。CPU 读回、软件颜色转换、像素上传、解码面复制计数全部为 0。Z1 每帧最多一次同设备 GPU 复制，S 单独报 CPU 占用。不能把 VP 必需的最终输出绘制算作搬运 |
| 帧率与延迟 | 无损隔离 LAN 持续运动图案，独立记录主机产帧。实际显示速率 ≥目标的 98%，非预期丢帧 ≤0.5%，接收完整帧到 Present p95 ≤2 个帧周期、p99 ≤3 个周期，无 >100 ms 非场景停顿。要求端到端证据时记录输入到光子，建议 LAN p95 ≤60 ms。高刷不足必须区分主机、网络、解码和显示瓶颈 |
| 交互和窗口 | hook 回调 p99 <1 ms，hold 满足到停止转发同一输入序列，无后续业务输入泄漏。控制条首个可交互画面 p95 ≤2 帧且 ≤35 ms。无菜单松键不额外等待，下一有效帧回画布。窗口/无边框首帧 p95 ≤100 ms，独占同屏 ≤1 s，超过 2 s 安全回退并报告。不能出现 RTSP 重连 |
| 投放 | 本地路径快照 256 项内，Drop/WM 在数据就绪后 p99 ≤2 ms，最大 ≤8 ms。外部 OLE 数据准备单列。慢 provider、目录枚举和请求等待引起的渲染线程阻塞为 0 次，投放前后显示 p99 差 ≤1 个周期 |
| 音频 | 正常负载连续 30 min，启动后环深 p95 ≤25 ms，非注入欠载和溢出为 0，音画偏差绝对值 p95 ≤40 ms。失焦旧队列立刻作废，实际静音 ≤已提交音频时长+1 引擎周期。记实际周期、端到端时延及设备恢复时间 |
| 操作与并发 | 30 min 串流+1 GiB 测试文件+终端输入回显，文件 SHA-256 一致。LAN 终端输入到回显 p95 ≤100 ms，无乱序、无凭据日志。回环 shell 建立 p95 ≤3 s，resize 生效 ≤250 ms。断流只结束该会话 |
| 内存/句柄 | 热身 10 轮，采稳定基线，100 次建立/销毁流、终端、网卡和窗口切换，每轮排空后 5 s 采样。GetProcessHandleCount、GetGuiResources(GDI/USER)、GetProcessMemoryInfo PrivateUsage、IDXGIAdapter3::QueryVideoMemoryInfo、线程与子进程数。最终相对基线 handle ≤+2，GDI/USER 各 ≤+1，私有字节 ≤+16 MiB，显存 ≤+32 MiB。最后 50 轮线性斜率私有字节 ≤64 KiB/轮、handle ≤0.02/轮。所有受测资源所有权计数和遗留子进程必须为 0 |
| 长稳 | 最重可用配置运行 8 h，每 5 s 采样，按计划每 30 min 切换焦点/菜单/拖放，每小时断网恢复一次。热身后每小时私有内存趋势 ≤2 MiB/h，无持续句柄增长、死锁、进程崩溃、设备未恢复、输入残留和权限漂移。另用 D3D debug、ASan 可用的 C 桥和故障注入运行，所有 ERROR/CORRUPTION、泄漏或释放后访问均失败 |

### 6.8 交付判决与复测

每门目录保留 `environment.json`、`commands.jsonl`、`cases.jsonl`、`checksums.sha256`、`summary.md`。按需加入 `capabilities.csv`、`frame-times.csv`、`resources.csv`、`screens/`、`diffs/`、`inventory.json`、`audit.json`、`migration.json` 和脱敏 trace。命令字段含参数模板和真实退出码，凭据用固定标记替换，禁止先写后删。以下 JSON 仅演示单条证据格式，尚无运行结果。

```json
{"run":"<run>","gate":"G3","case":"U-K02","build_sha256":"<hash>","environment":"L0","seed":"0x4D443330","status":"BLOCKED","expected":"最后一层关闭后按 hold 与焦点恢复","observed":"尚未执行","artifacts":[],"duration_ms":null}
```

- 每次报告列出通过/失败/受阻/未到期数量、失败最小复现、期望和实际、受影响组件、截图或偏移、硬件与证据 SHA。QA 不自行降低阈值。首次失败保留，修复后用新 run 重跑失败组、所有相关回归和最终完整门，不能靠重复尝试挑成功样本。
- **下列情况必须阻断发行**　未授权 shell、错误主机凭据发送、SAS/系统信任被静默改写、越权操作第三方安装、外部管理端口、卡键或光标未释放、未披露格式降级、缺失硬件正例、任一非允许品牌命中、签名或许可不完整、安装失败不可回滚、绝对路径越界。
- 判决只针对已测版本和设备。适用门任一 FAIL 即拒收。无 FAIL 但有 BLOCKED 亦不得发布。Stage 0 仅给出以上基线与执行规范，所有新增实现和实机门均待后续交付。

## 7. 复核入口

- 组网可复核 [features](https://github.com/EasyTier/EasyTier/blob/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c/easytier/Cargo.toml#L329)、[工厂](https://github.com/EasyTier/EasyTier/blob/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c/easytier/src/instance/factory.rs#L70)、[flags](https://github.com/EasyTier/EasyTier/blob/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c/easytier-proto/proto/common.proto#L8)、[防火墙](https://github.com/EasyTier/EasyTier/blob/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c/easytier/src/arch/windows.rs#L179)。
- 图像与音频可复核 [FFmpeg D3D11VA](https://github.com/FFmpeg/FFmpeg/blob/97bfcd7fe358ea076d7a52b2dcd623df140bcfb6/libavutil/hwcontext_d3d11va.h)、[DXGI tearing](https://learn.microsoft.com/windows/win32/direct3ddxgi/variable-refresh-rate-displays)、[D3D11 绑定约束](https://learn.microsoft.com/windows/win32/api/d3d11/ne-d3d11-d3d11_bind_flag)、[低延迟音频](https://learn.microsoft.com/windows-hardware/drivers/audio/low-latency-audio)、[SendSAS](https://learn.microsoft.com/windows/win32/api/sas/nf-sas-sendsas)。
- 捕获可复核 [目标与 Web 构建](https://github.com/ClassicOldSong/Apollo/blob/0cd32abaaa141d262477d039ac447b38fe99c394/cmake/targets/common.cmake)、[Windows 依赖](https://github.com/ClassicOldSong/Apollo/blob/0cd32abaaa141d262477d039ac447b38fe99c394/cmake/compile_definitions/windows.cmake)、[绑定地址](https://github.com/ClassicOldSong/Apollo/blob/0cd32abaaa141d262477d039ac447b38fe99c394/src/confighttp.cpp#L1559)、[NVHTTP](https://github.com/ClassicOldSong/Apollo/blob/0cd32abaaa141d262477d039ac447b38fe99c394/src/nvhttp.cpp#L900)、[桌面复制](https://learn.microsoft.com/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutput1-duplicateoutput)。
- 终端可复核 [russh 0.67.1](https://docs.rs/russh/0.67.1/russh/client/)、[vte 0.15.0](https://docs.rs/vte/0.15.0/vte/)、[ConPTY](https://learn.microsoft.com/windows/console/createpseudoconsole)、[DPAPI](https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)。
