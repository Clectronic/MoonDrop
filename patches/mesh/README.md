# MoonDrop 3.0 嵌入式组网补丁

适用于 Windows x64 统一根工作区下的 `crates/moondrop-mesh` 成员构建（已移除历史独立 `crates/moondrop-mesh/Cargo.lock`，统一使用根工作区 `Cargo.lock`）。外部源码保留上游版权、许可证和包名。

| 输入 | 固定值 |
|---|---|
| [EasyTier v2.7.2](https://github.com/EasyTier/EasyTier/tree/2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c) | `2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c` |
| `0001-moondrop-mesh-v2.7.2.patch` SHA-256 | `118CF1A6204EA6EC69C80433B1432A6C1CEF6024365DF7865CFEF3121522BF25` |
| 应用后 Git 树 | `bdcad2484c61f7ca796c66e1e0f4b6bbe43a31b9` |
| 根工作区 `Cargo.lock`（统一锁文件） | 仓库根目录 `Cargo.lock`（当前 SHA-256：`6E6B649B0BF89113A7D84541D3406A131C0888D749FA51A44CFEF02CC061F41E`） |
| [protoc 29.3 win64](https://github.com/protocolbuffers/protobuf/releases/download/v29.3/protoc-29.3-win64.zip) ZIP SHA-256 | `57EA59E9F551AD8D71FFAA9B5CFBE0CA1F4E720972A1DB7EC2D12AB44BFF9383`，已与 [WinGet 清单](https://github.com/microsoft/winget-pkgs/blob/master/manifests/g/Google/Protobuf/29.3/Google.Protobuf.installer.yaml) 比对 |

## 复现

在项目根目录的独立 PowerShell 进程中执行。安装现有工具链的目录保持只读。Cargo 的外部路径固定在 F 盘，移动缓存后同步调整 `crates/moondrop-mesh/Cargo.toml` 中的本地路径覆盖。统一工作区直接使用根目录 `Cargo.toml` 与 `Cargo.lock`。

```powershell
$ErrorActionPreference = 'Stop'
$b = 'F:\moondrop-build-cache'
if (!(Test-Path -LiteralPath $b)) { throw 'F 盘构建缓存不可用' }
$s = "$b\easytier-src"
$p = "$b\deps\protoc"
$env:CARGO_HOME = "$b\cargo-home"
$env:CARGO_TARGET_DIR = "$b\target-mesh"
$env:TEMP = $env:TMP = $env:TMPDIR = "$b\tmp-mesh"
$env:CARGO_INCREMENTAL = '0'
$env:CARGO_NET_GIT_FETCH_WITH_CLI = 'true'
$env:CARGO_PROFILE_DEV_DEBUG = $env:CARGO_PROFILE_TEST_DEBUG = '0'
$env:PROTOC = "$p\bin\protoc.exe"
$env:PROTOC_INCLUDE = "$p\include"
$env:PATH = "$p\bin;$env:PATH"
if (!$env:RUSTUP_HOME) { $env:RUSTUP_HOME = "$env:USERPROFILE\.rustup" }
foreach ($key in 'HOME','LOCALAPPDATA','APPDATA','XDG_CACHE_HOME','SCCACHE_DIR') {
    [Environment]::SetEnvironmentVariable($key, "$env:TEMP\$key", 'Process')
}
foreach ($dir in $p,$env:TEMP,$env:CARGO_HOME,$env:CARGO_TARGET_DIR,$env:HOME,$env:APPDATA,$env:LOCALAPPDATA) {
    [void][IO.Directory]::CreateDirectory($dir)
}
function Confirm-MeshExit { if ($LASTEXITCODE -ne 0) { throw "退出码 $LASTEXITCODE" } }
$zip = "$p\protoc-29.3-win64.zip"
if (!(Test-Path -LiteralPath $zip)) {
    curl.exe -fLsS 'https://github.com/protocolbuffers/protobuf/releases/download/v29.3/protoc-29.3-win64.zip' -o $zip
    Confirm-MeshExit
}
if ((Get-FileHash -LiteralPath $zip).Hash -ne '57EA59E9F551AD8D71FFAA9B5CFBE0CA1F4E720972A1DB7EC2D12AB44BFF9383') { throw 'protoc 校验失败' }
Expand-Archive -LiteralPath $zip -DestinationPath $p -Force
& $env:PROTOC --version
Confirm-MeshExit
& $env:PROTOC "-I$env:PROTOC_INCLUDE" "--descriptor_set_out=$env:TEMP\verify.pb" google/protobuf/descriptor.proto
Confirm-MeshExit
if (!(Test-Path -LiteralPath $s)) {
    git clone -c core.autocrlf=false --branch v2.7.2 --depth 1 --single-branch https://github.com/EasyTier/EasyTier.git $s
    Confirm-MeshExit
}
& .\patches\mesh\apply-mesh-patches.ps1 -Source $s
cargo clippy --locked -p moondrop-mesh --all-targets -- -D warnings
Confirm-MeshExit
cargo test --locked -p moondrop-mesh --lib
Confirm-MeshExit
cargo test --locked -p moondrop-mesh --test mesh_loopback -- --test-threads=1
Confirm-MeshExit
cargo tree --locked -p moondrop-mesh -e features
Confirm-MeshExit
cargo tree --locked -p moondrop-mesh -d
Confirm-MeshExit
```

补丁脚本使用临时 Git 索引校验目标树，拒绝错误提交、不同的本地修改和未跟踪文件。重复运行时校验已有结果。需要更新补丁时，在已审核副本中执行 `git -c core.autocrlf=false diff --binary --full-index --no-ext-diff --no-color --no-renames --output=<补丁路径> HEAD`，再同步更新脚本和本页中的哈希。

## 变更和边界

- 删除网卡创建、销毁时所有防火墙写入，移除广播捕获模块入口。WinDivert 仅按需绑定未启用的 `faketcp`，Windows 7 thunk 和第三方库搜索路径仅用于未启用的 CLI。网卡名、全局互斥对象、GUID 命名空间、实例名、UPnP 描述、默认 STUN 和日志名已调整。显式名称也检查设备树冲突，并修正 `tun_name.rs` 并发命名单测使用 `strip_prefix("MoonDrop_")`。
- 监听器规划器（`easytier-core/src/listener/plan.rs`）将 `has_explicit_ipv6_listener()` 去重逻辑统一应用于 TCP、UDP 和 QUIC，避免显式双栈监听器触发重复 IPv6 shadow listener 监听重试。
- `PeerConnInfo`（`core_peer.proto` / `api_instance.proto`）补充显式连接来源枚举 `PeerConnOrigin origin`，保留普通直连与打洞直连（`TcpHolePunch` / `UdpHolePunch`）的精确溯源，避免共存切换默认连接时误判为 `Unknown`。
- 保留握手、报文、加密算法、路由协议及网络身份计算。两层网络身份的 Debug 输出隐藏内容，析构时清零密钥和摘要。上游包标识和协议常量仍保留，不能据此证明全产品品牌扫描通过。
- `no_tun` 使用进程内 IP 收发接口，保留真实的 peer 路由、加密和 TCP 回环传输。仅在无网卡且无代理的场景分离套接字代理需求。M1 使用实验 IP 协议号 253，每轮 100 个请求、100 个回应，按往返耗时分桶，检查错误密钥隔离、离线观察及端口重绑，连续 100 轮。
- 直接启用 `tun`、`management`、`aes-gcm`、`tcp-hole-punch`、`upnp`、`dns-resolver`。`management` 引入管理类型、日志和 Web 客户端代码，引擎不启动管理服务器、日志订阅器或 Web 客户端。实际 Windows 图包括 `rust-tun` 的 `43621f70b02c47086b40d34fdde997719668a6c0` 和 `service-manager-rs` 的 `5eb28f7a686858eea4f4933534ed989d3b71dc2a`。上游 `oauth2` 覆盖、`thunk`、`windivert` 均未进入构建图。
- 真实 TUN 部署需另行校验受保护路径中的 Wintun、签名、网卡 GUID、路由、DNS 和防火墙差分。M1 的无网卡结果不涵盖 M2，亦未验证 M3 的 2.7.1／2.7.2 混合中继或线上版本。


## 历史独立工作区验收记录（已归档）

> 以下为整合进入根工作区前的历史独立构建验收证据（独立 `Cargo.lock` 已移除，当前复现统一以上述根工作区 `Cargo.lock` 与新版补丁树为准）。

2026-12-27，Windows x64 MSVC，Cargo 1.100.1，历史独立工作区。以下三条命令的退出码均为 0。完整测试和专项测试在两个独立的测试进程中运行，各自串行完成 100 轮。

| 检查 | 实际结果 |
|---|---|
| `cargo clippy --manifest-path crates/moondrop-mesh/Cargo.toml --all-targets -- -D warnings` | 本 crate 无警告。上游 easytier-core 1 条、easytier 7 条未使用项警告 |
| `cargo test --manifest-path crates/moondrop-mesh/Cargo.toml` | 单测 13 passed，0 failed，0 ignored，0.40 s。M1 1 passed，0 failed，0 ignored，311.87 s。文档测试 0 项 |
| `cargo test --manifest-path crates/moondrop-mesh/Cargo.toml --test mesh_loopback -- --test-threads=1` | M1 1 passed，0 failed，0 ignored，311.70 s |
| 补丁重放 | 干净检出应用成功，重复执行树一致，额外修改触发拒绝且原文件未被覆盖 |
| 最终回环测试 EXE 的 SHA-256 | `D0088B1CC56D9A6AB41319CD47A45D611FF7C485474D7B65AFC32F143484997A` |
| MSVC 14.44.35230.0 的 `dumpbin /dependents`、`/imports` 和 `/headers` | 无 Packet.dll、WinDivert 或 Wintun 静态导入，延迟导入目录大小为 0 |
| 运行时抽样 | 每个进程均有 34 个已加载模块，无上述三项。TCP 仅监听回环地址，UDP 客户端有临时通配绑定，未观察到 RPC 端口 |

原始证据位于本机 `F:\moondrop-build-cache\tmp-mesh` 中的 `clippy-final.err`、`test-final.out`、`m1-final.out`、`cargo-tree-features.txt`、`cargo-tree-duplicates.txt`、`dumpbin-dependents.txt`、`dumpbin-imports.txt`、`runtime-*.txt` 和 `test-sockets.txt`。该缓存不随源码发布。
