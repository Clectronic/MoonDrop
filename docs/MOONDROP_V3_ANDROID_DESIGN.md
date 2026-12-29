# MoonDrop 3.0 Android 主控端架构冻结规范

**v2.1 · GPT-Reviewed Architecture Freeze + Cross-ISP Anti-Loss Addendum**　|　2026-12-27　|　取代 v2.0

本规范冻结 Windows 宿主与 Android 主控端的接口、失败行为和验收条件。依据为联合审查台账 `F:\moondrop-build-cache\audit-ledger\codex-design-review-win-android.md` 的 Part A、Phase 0–6 和当前生产协议。方括号编号对应审查决议。下文标明的新增接口、宿主加固和设备能力均待实现或实测。**设计冻结不代表代码、真机互通或发布验收通过。** 全面开发须通过第 9 章的两项先行验证。

## 1. 平台基线、能力边界与明确不保证项

### 1.1 主控角色与注册契约

- 最低 Android 12（API 31），仅 `arm64-v8a`。以 Android 15（API 35）行为和 16 KB 内存页为发布基线，同时覆盖 4 KB 页。API 存在不代表硬件、驱动、权限或当前路由可用。
- 包名 `com.moondrop.remote`。手机竖屏使用 Compose 底栏，平板及宽屏使用 NavigationRail 双栏，适配折叠、旋转、分屏和键盘扩展坞。串流使用 SurfaceView，控制栏、触控板和虚拟键覆盖在视频上方，始终保留本地安全区。
- 只发起 Android → Windows 3.0 控制、投递、下载和终端连接。Android 不推流、不运行 ConPTY、不开放入站文件服务器。接收文件由客户端主动下载。Mesh 对等传输所需的网络套接字不构成业务监听服务。

新增版本化注册与心跳能力，协调站须在设备摘要中保留版本与角色。Android 的 `DeviceCapabilities` v1 固定如下。

```json
{
  "version": 1,
  "can_control": true,
  "can_host_capture": false,
  "can_host_terminal": false,
  "can_receive_drop": false
}
```

新协调站允许纯主控端没有可拨入的 `transfer_port`。旧站要求非零时，仅在已约定的兼容配置中以保留非零值占位，标记不可拨入，禁止据此实际监听或发布接收能力。无法表达该语义时明确提示升级。未识别的能力版本不得授予新增权限。`can_control` 表示客户端能发起请求，授权由宿主逐操作决定。

### 1.2 分期与承诺

| 里程碑 | 交付边界 |
|---|---|
| v1.0 MVP | 登录、注册、设备列表，IPv6/LAN/Mesh，真实首配，H.264/HEVC 4:2:0 SDR 硬解，60 Hz 基线及已验证高刷，Oboe/Opus 与耳机切换，标准键鼠、PointerCapture、触控板、CJK IME、基本手柄、手动剪贴板、生命周期与安全断开 |
| 完整 v1.0 | 物理桌面、隔离虚拟副屏、隐私熄屏虚拟屏，独立授权的电源与快捷键、前台剪贴板同步、条件式 WOL，SAF 投递与共享盘，两种终端，多手柄、直触和虚拟键编辑器。按真机矩阵开放 USB HID 独占、Main10、AV1、HDR10 和高刷新率 |
| v1.1 | 单独验收麦克风上行与 Windows 虚拟麦，评估 USB-C 外接独立显示和 DeX。v1.0 不录音 |

不保证第三方 VPN 下可打洞、跨网广播可达、系统组合键全穿透、USB 可枚举或达到标称回报率。硬件密钥级别、蓝牙音质与时延、DAC 切换、屏幕刷新率、后台存活和 SAF 续传均由实测能力决定。UI 显示已验证能力、降级原因和用户可采取的操作。身份、权限、加密或隐私桌面验证失败必须停止，禁止通过换路、换协议或换账户绕过。

## 2. 无 TUN 用户态 Mesh、传输与路由

### 2.1 运行模式 [AD-01] [AD-02]

现有 `moondrop-mesh` 受 Windows 条件编译约束。旧 headless `no_tun=true` 清空 STUN、仅允许回环中继和 TCP 监听，关闭 IPv6、UDP/对称 NAT/TCP 打洞与 UPnP，旧包接口还受 `tun` 和非移动目标限制。保留其隔离测试语义。新增 `MeshExecutionMode::{WindowsTun, AndroidUserspace, IsolatedLoopbackTest}`，由目标和显式配置选择，生产构建禁止误启测试模式。

| 能力 | WindowsTun | AndroidUserspace | IsolatedLoopbackTest |
|---|---|---|---|
| OS TUN / 系统路由修改 | 启用 / 按策略 | 禁止 / 禁止 | 禁止 / 禁止 |
| 真实中继、STUN、UDP 打洞、IPv6 外层 | 允许 | 允许，服从网络策略 | 全部禁止 |
| TCP 打洞 | 允许 | 按平台能力 | 禁止 |
| 用户态 DataPlane | 可选 | 必须 | 可选，仅隔离环境 |

**运行模式与传输偏好分开选择。** Windows 和 Android 共用 `MeshTransportMode` 语义。默认 `UdpPreferred`，界面显示“UDP 优先（默认 · 低延迟 P2P）”。跨运营商 UDP 受限时可选 `TcpBgpAntiThrottle`，显示“TCP/BGP 抗限速（绕过跨网 UDP QoS）”。此选项改变 Mesh 外层协议偏好，不能保证绕过限速。是否强制中继由独立开关决定。

旧配置缺少 `mesh_transport_mode` 时继承 UDP 优先。`mesh_force_bgp_relay`、`mesh_enable_kcp_proxy`、`mesh_enable_udp_fec` 默认均为 `false`。Windows 旧 `no_tun=true` 始终按隔离回环测试运行，忽略生产传输偏好。Android 用户态路径必须显式选择生产运行模式，不复用该布尔值。

锁定 EasyTier 2.7.2，提交 `2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c`。显式启用 `smoltcp` → `easytier-core/proxy-smoltcp-stack`，逐目标验证最小 feature 闭包。DataPlane 可独立启动，gateway 与 proxy 的 feature 和启动计划分开，不能依赖 `port_forward_adapter` 隐式启动。

1. 从实例取得 `data_plane_session(&instance_id)`，关联生命周期及 generation。通过 `data_plane_tcp_connect(&instance_id, dst_addr, timeout)` 提供可注入 TCP stream。`data_plane_tcp_bind(...)` 虽存在，纯主控不开放通用监听。
2. 每个独立流调用 `data_plane_udp_bind(&instance_id, 0, timeout)`，由数据平面分配源端口，用 `DataPlaneUdpSocket.local_addr()` 记录虚拟源，通过 `send_to()`、`recv_from()` 保持数据报边界并校验来源。实例停止或换代立即使句柄失效，唤醒挂起 I/O，关闭并回收。
3. 验证入口为上游 `easytier-core/src/instance/{manager,lifecycle}.rs`、`gateway/dataplane/{mod,udp}.rs`。源码提供 API，Android NDK 编译、吞吐和持续时延由 Spike A 证明。

### 2.2 身份与拨号分离 [AD-03] [AD-04]

`VerifiedPeerEndpoint` 是认证后不可变的逻辑目标。首次探路先从可信设备摘要取得 daemon 身份，固定证书完成 ping 后补齐已核实字段。未公告 capture 身份的目标只允许不依赖 capture 的操作。以下为共享接口契约，非现有源码声明。

```text
VerifiedPeerEndpoint = {
  device_id, logical_ip, transfer_port, capture_ports,
  daemon_cert_sha256, capture_server_id, capture_cert_pin
}
RouteSession = { generation, peer: VerifiedPeerEndpoint,
                 kind: RouteKind, observation: TunnelObservation,
                 transport: TransportProvider }
TransportProvider = connect_tcp | bind_udp | prepare_native_endpoint | cancel
```

证书、Host、URL、票据目标和 SSH 信任索引只认逻辑身份。拨号、绑定、超时与取消只走当前 `TransportProvider`。同一逻辑目标可经直连系统 socket 或 Mesh DataPlane 访问。直连不启动桥。h2、NVHTTP(S)、SSH 注入 TCP stream，Quinn 首选自定义 `AsyncUdpSocket`，必要时使用会话独占 UDP 桥。C 媒体库需要系统 socket 时才由窄接口提供会话级回环端点，覆盖地址解析、默认探测、RTSP、RTP 和 ENet，禁止绕过 provider 探测默认端口。

通用 `port_forward` 按本地客户端和规则分配 flow，容量 256，按 30 秒周期清理空闲 600 秒的流，满时淘汰。它不解析加密 RTSP、SDP 或 SETUP，不能保证原始源端口、动态映射或授权源过滤。capture 校验音视频 PING 内容后分别学习实际来源，允许源端口转换，但每条流学习后的虚拟端点必须稳定。

桥表以 `(session_generation, channel, local_socket, logical_remote_ip, logical_remote_port, virtual_source_port, bridge_socket)` 绑定。仅绑定回环并预先限定本地发送 socket，远端回包按授权 IP、端口与代际过滤。每条 RTP/ENet 流独占一个虚拟 UDP socket，禁止跨代复用、空闲淘汰或转为任意目标代理。失效时先封闭收发，再取消任务并释放两端 socket。

### 2.3 加密 RTSP 与 SETUP 屏障 [AD-05]

| 通道 | 基准端口关系 | 默认值 | 生效时点 |
|---|---|---:|---|
| NVHTTP / NVHTTPS | base / base − 5 | 47989 / 47984 | 由已授权配置确定 |
| RTSP TCP | base + 21 | 48010 | 校验 `sessionUrl0` 后，首次拨号前 |
| Audio UDP | base + 11 | 48000 | SETUP 解析后，音频通知前 |
| Video UDP | base + 9 | 47998 | SETUP 解析后，视频 socket 启动前 |
| ENet UDP | base + 10 | 47999 | 控制端口与 connect data 就绪后，连接前 |
| capture 管理 | Windows 本机专用 | 47990 | Android 永不访问或映射 |

偏移只用于基准配置，检查端口范围和溢出。媒体以本次加密 SETUP 的合法 `server_port` 为准，保留 `X-SS-Ping-Payload` 与 `X-SS-Connect-Data`。拒绝错误主机、管理端口、非法或冲突结果。不得以回环地址覆盖 `serverInfo->address` 的逻辑身份或篡改 URL 校验。

```text
on_remote_endpoint_negotiated(generation, channel, remote_ip, remote_port, &local_endpoint)
    → 校验当前代与授权目标 → 直连端点或建立专属桥 → Ready / Error
Audio SETUP → hook Ready → notifyAudioPortNegotiationComplete() → 首个 PING
Video SETUP → hook Ready → 启动视频 socket
Control SETUP + connect data → hook Ready → enet_host_connect()
```

音频 PING 可早于整个握手完成。钩子必须位于 `notifyAudioPortNegotiationComplete()` 之前。每次等待可取消且有截止时间，禁止 sleep 猜测就绪或等 `LiStartConnection()` 返回才建桥。任一失败终止本代并统一回收。对照 `protocol-src/src/{Connection,RtspConnection,AudioStream}.c` 及 `apollo-src/src/{rtsp,stream}.cpp`。

### 2.4 传输选择与 MTU [AD-06]

| 用途 | 目标和协议 | 允许的回退 |
|---|---|---|
| 探路、控制、投递 | `peer.transfer_port` 上固定证书的 TLS + ALPN `h2` | 不降至明文或 HTTP/1.1 |
| 共享盘 | `route.ping.quic_port`，ALPN `moondrop-quic-v1` | 仅传输不可达且可安全重试时走固定证书 h2，写入结果未知先对账 |
| Mode A | `ping.quic_port`，ALPN `moondrop-terminal-v1` | 按第 8 章切换 TLS 1.3 + HTTP/1.1 |

`PeerPingResponse.quic_port: Option<u16>` 缺失表示未公告，零端口无效。不能猜测 UDP 29876 或复制 TCP 端口。QUIC 初始最大数据报按 1200 字节起步，实际路径须承载至少 1200 字节的 Initial UDP 载荷。分别测 VPN、IPv6、Mesh 封装后的 PMTU、丢包和黑洞。视频 `packetSize` 与 QUIC 独立，媒体加密开销由共享 C 栈统一计算。按移动端可用内存为每连接、流和总队列设置上限，先施加背压，记录峰值，不照搬桌面 32/64 MiB 窗口。

**Mesh 外层传输。** 生产模式均设 `latency_first=true`。下表为生成 TOML 后须逐项回读的值。切换模式保留用户保存的选项，由 `DaemonConfig::effective_mesh_kcp_proxy()` 和 `DaemonConfig::effective_mesh_udp_fec()` 重新计算本地请求。业务层仍遵守上表的协议、证书和重试约束。

| 模式 | `default_protocol` | `enable_kcp_proxy` | `disable_kcp_input` | `disable_relay_kcp` | `enable_udp_fec` |
|---|---|---|---|---|---|
| UDP 优先 | `udp` | KCP 开关 | `false` | KCP 开关取反 | UDP FEC 开关 |
| TCP/BGP | `tcp` | `false` | `true` | `true` | `false` |
| 隔离回环测试 | `udp` | `false` | `true` | `true` | `false` |

- UDP 优先允许接收对端发起的 KCP。主动代理是面向 TCP 文件传输的独立高级选项。构建须包含上游 `kcp` 特性，否则引擎启动时会关闭代理、输入与转发。验收须核对运行时实际状态，不能只凭 TOML 宣称代理已启用。TCP/BGP 对显式中继只拨 TCP，禁止叠加 KCP 或在 TCP 上使用 UDP FEC。
- UDP FEC 是实验性逐连接纠删恢复。双方支持 `udp-fec-v1` 且任一端请求即可在新 UDP 连接上双向生效，默认排除 KCP 和 QUIC 代理包。满批每 10 个源包产生 2 个修复包，短批和填充可能使字节开销更高。链路饱和时仍会丢包，须对照测量有效吞吐、排队和恢复率。

### 2.5 路由证据与 VPN 共存 [AD-07]

按 `RoutePolicy` 优先尝试 IPv6 直连、同链路 IPv4 LAN、Mesh。保留 Windows 的四个 `RouteKind`，另设 `TunnelObservation::{Unknown, Direct, Relayed}`。未获遥测前保持候选状态，不能显示已验证 P2P。

| 已核实路径 | RouteKind / 隧道观测 | remote | 初始视频 packetSize | `StreamFecRouteTier` | 自动视频 FEC |
|---|---|---|---:|---|---:|
| 接口、同链路及 MTU 均确认的 LAN | DirectLan / 不适用 | false | 1392 | DirectLan | 10% |
| IPv6 直连 | DirectIpv6 / 不适用 | true | 1024 | DirectIpv6 | 15% |
| Mesh P2P | DirectP2p / Direct | true | 1024 | MeshDirectP2p | 25% |
| 获准中继 | RelayedEmergency / Relayed | true | 1024 | RelayedOrUnknown | 30% |
| Mesh 尚未确认 | 候选未定 / Unknown | true | 1024 | RelayedOrUnknown | 30% |

**强制 BGP 中继。** 常规 Mesh 设 `disable_p2p=false`、`need_p2p=true`，`p2p_only` 取中继许可的反值。生产模式开启 `mesh_force_bgp_relay` 必须同时满足 `allow_cloud_relay_emergency=true` 和中继列表非空，并通过地址校验。缺许可或缺节点时返回 `MeshError::InvalidConfig`，禁止回退直连。通过后设 `disable_p2p=true`、`need_p2p=false`、`p2p_only=false`。隔离测试固定为 `false / true / true`。对端声明 `need_p2p=true` 时仍可能触发打洞。强制策略下须核实真实中继路径，无法确认时暂停业务。

**按路由计算视频 FEC。** 每次建流或路径换代调用 `resolve_stream_fec_percentage`。先处理 `stream.fec_percentage` 手动值，限于 10%–40%。缺省为 `None`，当该媒体路径的 Mesh UDP FEC 实际生效时，自动视频 FEC 固定 10%，避免双层冗余。其余情况按表取值。`effective_mesh_udp_fec()` 只表示本地请求，不能替代当前连接的协商结果。向宿主提交 `CaptureFecConfigRequest { fec_percentage: u8 }` 时使用解析后的百分数，按控制租约校验并记录实际应用结果。

未知路径采用中继限额，证明直连后才提速。禁用云中继时上下层共同禁止中继，无法证明符合策略则暂停。切换路径重算文件与媒体预算。显式设置 `STREAM_CFG_LOCAL` 或 `STREAM_CFG_REMOTE`，禁用地址启发式 AUTO，所有路线要求 `ENCFLG_ALL`。

Android 不申请 `VpnService`、不占 VPN 槽、不改系统路由、不调用其他 VPN 的 `protect()`。用 `ConnectivityManager.NetworkCallback` 监听默认网络、`TRANSPORT_VPN`、计费与后台限制，结合可见的锁定 VPN 策略和实测连通性诊断 Clash 等代理。无法观测时报告未知。仅在系统与用户允许时选择网络或提示用户配置分应用绕过。强制代理、UDP 被滤或禁止旁路时允许受限或失败。Wi-Fi/蜂窝切换、虚拟 IP 改变时废止旧 route generation，取消旧拨号与桥，重新认证探路，禁止自动重放有副作用操作。

## 3. 首次配对、身份、密钥轮换与串流启动

### 3.1 四种身份与权限边界 [AD-08]

| 身份 | 信任来源与用途 | 禁止混用 |
|---|---|---|
| Android 设备 TLS 证书 | 独立生成，在协调站登记叶证书 SHA-256，标识来源设备并用于终端 mTLS | 不用作 capture 配对证书 |
| Windows daemon TLS 证书 | 从已认证的 `DeviceSummary.cert_sha256` 固定，验证 h2、QUIC 与终端备用 TLS | 不用作 capture pin |
| Android NVHTTP RSA 客户端证书 | 每个配对身份持有稳定的 RSA-2048 X.509 证书和 Keystore alias，执行配对签名、NVHTTPS 客户端认证 | 不复用设备证书或终端 proof 密钥 |
| Windows capture 证书与 SPKI identity | 从固定证书的 daemon ping 得到 `capture_server_id`，核对服务端证书计算出的 `spki-…`，保存经验证的 `server_cert_pem` 用于 NVHTTPS 固定 | 不接受显示名、未认证 `uniqueid` 或 daemon 摘要替代 |

生产协调站使用 HTTPS 和 `coord_cert_pins`。核验站点角色、集群与 leader epoch，非幂等写只交当前主站，备用站陈旧时不接受其敏感授权。设备证明公钥须另行可信绑定，协调站票据验签公钥仅用于验票。缺失可信服务端身份时禁止首配和重配。将来支持 CA 签发链须另设 `VerifiedCa` 校验分支，禁止以其作为 SPKI 不匹配时的回退。

将 `Probe`、`FileDrop`、`SharedRead/SharedWrite`、`ClipboardRead/ClipboardWrite`、`CapturePair`、`CaptureLaunch`、`CaptureTakeover`、`PowerControl`、`SystemHotkey`、`TerminalOpen` 分开授权。上述范围为 Phase 1 宿主契约，现有普通 transfer ticket 不具备全部字段。每个 handler 按来源、目标、用途、有效期、策略与撤销代际验证。旧站无法证明权限时拒绝敏感功能。离线 `OfflineFileLease` 仅限获准文件操作，账户共享密钥不能代授控制权。

### 3.2 首配事务与双分支汇合

1. 登录后按第 1 章角色注册设备证书摘要，取得 `device_id`、`device_token`、`mesh_config` 和 `ticket_verify_public_key_b64`。从已认证的设备目录选择目标，按目标设备串行化首配，生成本次 generation、绝对截止时间与取消令牌。
2. `POST /api/v1/tickets/transfer` 取得探路票据，固定 daemon 叶证书，以 HTTP/2 `GET /p2p/v1/ping`。校验 `ping.device_id`、`allow_control`、`capture_online`、`capture_credentials_configured` 和非空 `capture_server_id`。未知就绪状态不能视作成功。取得独立配对授权后继续。
3. 创建临时 RSA 身份、稳定证书与随机四位数字 PIN（保留前导零）。按锁定的配对状态机进行 NVHTTP 引导。未认证的 `/serverinfo` 仅提供协议参数，不建立信任。只允许配对协议规定的引导步骤使用 NVHTTP，绝不将 NVHTTPS 失败降级到 HTTP。

```mermaid
sequenceDiagram
    participant A as Android 主控
    participant D as Windows daemon
    participant C as Windows capture
    A->>D: 固定证书 h2 ping
    D-->>A: device_id 与 capture_server_id
    A->>C: NVHTTP /serverinfo
    A->>C: /pair?phrase=getservercert&salt=…&clientcert=…
    Note over A,C: write_all 和 flush 成功后才派发一次 PIN
    par 宿主授权分支
        A->>D: POST /p2p/v1/capture/auto-pair
        D->>C: 本机管理 mTLS POST /api/pin
        D->>C: 查询客户端 UUID 和证书摘要，核对后授权
        D-->>A: paired 与 permissions_granted
    and 配对协议分支
        C-->>A: server certificate
        A->>A: 计算 SPKI 并核对 expected_server_id
        A->>C: clientchallenge → serverchallengeresp → clientpairingsecret
        A->>C: 固定证书的 pairchallenge
        C-->>A: 配对结果
    end
    A->>A: 同代双成功后原子提交绑定
    A->>C: NVHTTPS mTLS /applist
```

4. `CaptureAutoPairRequest` 仅发送 `{pin, client_device_id, client_name}`。名称符合 capture 限制，仅作展示。PIN 分支不阻塞证书读取与挑战应答。daemon 独占本机管理通道，以真实客户端 UUID 和证书摘要校验授权对象。客户端要求协议分支成功且 `paired && permissions_granted`，响应若含 `capture_server_id` 必须与已认证值相同。
5. 宿主绑定表以账户、来源设备 ID 和身份指纹、capture 客户端 UUID 和证书指纹、capture server ID、generation 定位。Android 原子保存对应配对记录、alias 与服务端 pin，禁止按名称找回。复用前重新验证 ping 与固定证书的 NVHTTPS 访问。
6. 每次交换、签名与提交前复核 generation、撤销和截止时间。409 表示有待处理配对，不抢占或重复提交 PIN。取消、超时、错误 PIN、拒绝授权或单边成功时关闭可中断 I/O，取消并收齐两分支，进入 `Reconciling`。按本次 UUID 和证书核查并清理部分授权和临时密钥，结果未知先对账，禁止先重试。只取消外层 future 不能终止已开始的阻塞操作。

字段基准为 `moondrop-core/src/protocol.rs` 的注册、`PeerPingResponse`、`CaptureAutoPairRequest/Response`，以及 `moondrop-daemon/src/{launcher,transfer_server,capture_ctrl}.rs`、`moondrop-player/src/nvhttp.rs`。稳定 UUID 绑定与事务撤销是宿主改造要求。

### 3.3 外部签名与轮换 [AD-09]

现有 `Pairing.c` 解析 `clientKeyPem` 并调用 `PltSignData()`，Windows NVHTTPS 路径读取 PEM 私钥。正式 Android 实现使用不可导出的 Keystore RSA-2048 和以下共享委托。

```text
IdentitySigner
  certificate_chain() → CertificateChain
  supported_algorithms() → SignAlgorithm[]
  sign(SignRequest { key_ref, purpose, algorithm, message, generation }) → Result<Signature>
```

- 配对 ABI 新增外部签名上下文和回调。委托路径只解析公开证书、核对公钥和签名能力，跳过 PEM 私钥解析。在原 `PltSignData` 位置对协议要求的原始数据签名，按锁定 `PlatformCrypto.c` 的摘要和 padding 验证黄金向量，禁止重复哈希。回调失败即终止，释放签名缓冲及上下文。Windows 旧 PEM 后端只作为同一接口的另一实现。
- NVHTTPS 通过支持外部签名的 TLS provider 或平台 TLS 自定义 `KeyManager` 提交同一客户端证书链。TLS CertificateVerify 单独协商 RSA 算法及 padding，分别验证配对与 TLS 签名。Rust 统一处理 XML、URL、证书和身份校验。Keystore 只在专用工作线程操作，签名限定用途、密钥和本代请求。禁止自动切换为 AES-GCM 包装的软件 RSA。
- 记录 `KeyInfo.getSecurityLevel()` 返回的软件、TEE 或 StrongBox 等实际级别。令牌、Mesh 秘密与 SSH 凭据用 Keystore AES-256-GCM 分项保护，每次加密使用独立 nonce，绑定账户与用途，排除明文备份。会话密钥和可控明文缓冲用后清零。禁止在日志、崩溃报告或第三方遥测中记录 PIN、查询串、令牌、密钥和正文。
- 轮换按 `PendingRotation → Registered → Activated → Retired` 执行，登记失败保留未撤销旧身份供恢复，旧代连接不得操作新代。退出登录清理凭据及备份并记录失效代际。换机、恢复备份、锁屏凭据变化或密钥失效时重新检查 alias 和登记状态，设备密钥丢失重新注册，配对密钥丢失重新配对。宿主证书或 SPKI 变化先停用旧绑定，经可信通道重新验证和授权，禁止静默改 pin。

### 3.4 控制租约与跨平台协议补丁 [AD-10]

首配完成后才申请短租约，避免配对耗时超过旧版 15 秒 claim 宽限。先查忙碌状态，空闲时 claim，已有控制者时仅按用户明确授权 takeover。当前 `/p2p/v1/capture/claim` 按 handler 使用 `CaptureTakeoverRequest`（`requester_device_id`、`requester_name`、可选 `stream_summary`、`route_summary`）。按目标串行启动，禁止误用同名近似 DTO。

宿主租约依次经历 `Authorize → Reserve → Configure → Launch → FirstFrameConfirmed → Active → Revoking → Released`。绑定来源设备、capture UUID、目标、会话 ID、授权代际、桌面策略与过期时间。保存显示配置，应用并读回显示拓扑和编码策略。虚拟显示必须实际存在，隐私熄屏失败或状态未知立即中止并恢复，不能改用物理桌面。编码降级须报告实际结果。

用真实 `/applist` 选择 `app_id`，经 NVHTTPS `/serverinfo` 协商能力，再 `/launch` 或 `/resume`。capture 必须复核租约。严格校验 `sessionUrl0` 后启动 `LiStartConnection()`，实际首帧显示后才宣布连接、确认租约并允许远端输入。失败、撤权、换账户、超时或结束均按本代释放并恢复桌面，失败持久化重试，旧停止事件不得关闭新会话。

以 `moondrop-player/build.rs`、`src/{nvhttp,session}.rs` 和锁定 `protocol-src` 为依据，将下列清单作为两平台共同构建与互通检查项。补丁输入、顺序、上游版本、输出摘要和黄金样本一起归档，匹配位置漂移即构建失败。

| 位置 | 必须保留或新增的行为 |
|---|---|
| `Connection.c` | 删除首帧前鼠标抖动。终止事件产生时把 generation 冻结进 `TERMINATION_CALLBACK_CONTEXT`，异步回调只使用捕获值。登记、完成及排空未决终止回调后才释放旧上下文 |
| `RtspConnection.c` | SETUP 前检查兼容服务端、加密 RTSP、`SS_ENC_AUDIO`、`SS_ENC_VIDEO`、`SS_ENC_CONTROL_V2` 和本地 `ENCFLG_ALL`，任一缺失按 `-701` 终止，禁止降级 |
| `SdpGenerator.c` | `x-nv-video[0].dynamicRangeMode` 由 `md_sdp_dynamic_range_mode()` 显式提供，10-bit 标记不能直接打开 HDR |
| 启动参数 | 每次 launch 和 resume 都用安全随机源刷新 16 字节 AES `rikey` 和 32 位 `rikeyid`，IV 前 4 字节为大端 `rikeyid`，其余 12 字节为零。保留 `LiGetLaunchUrlQueryParameters()` 的 `corever=1`，据实填写手柄 mask |
| URL 与网络 | 共用 `validate_session_url()`，仅接受 `rtspenc://`、精确授权 host 和非零预期端口，规范化括号 IPv6，只允许空路径或单个尾斜杠。拒绝用户信息、查询、片段、重定向与意外地址。显式填写第 2 章 remote、packetSize、加密策略 |
| 新增 ABI | `Pairing.c` 增加签名委托，连接与各 SETUP 通道增加第 2 章传输钩子和 Ready 屏障。直连后端沿用系统 socket，两平台执行同一校验与取消规则 |

## 4. 统一跨平台 Rust Core 与原生边界

### 4.1 抽取结构 [AD-27]

以下为目标工程结构。现有 player 含 Windows、OpenSSL 等直接依赖，mesh 受 Windows 条件编译限制，terminal 的持久化和 ConPTY 具有平台依赖。**共享逻辑必须从原实现抽取并由双方依赖，严禁镜像复制或独立重写。**

| crate | 唯一责任与边界 |
|---|---|
| `moondrop-core` | protocol DTO、crypto、route_policy、path_guard、transfer_manifest，统一版本及协议常量 |
| `moondrop-client-core`（新增） | coord_client、peer_transport、route_selector、transfer_client、shared_drive_client、terminal_client，负责发起跨平台客户端操作 |
| `moondrop-stream-core`（新增） | nvhttp_protocol、pairing、stream_plan、capability_negotiation、input_state_machine、audio_policy、session_generation。将 `crate::ffi::MODIFIER_*` 等常量移出 Windows FFI |
| `moondrop-mesh` | common 配置校验、遥测与生命周期，隔离 windows_tun、userspace 和回环测试后端 |
| `moondrop-terminal` | protocol、authorization、VT、SSH 与注入接口，ConPTY 和 cred_store_windows 限 Windows。引用 core 唯一票据类型 |
| `moondrop-mobile-ffi`（新增） | Android cdylib `libmoondrop_mobile.so`，导出低频控制、状态、句柄和平台适配，禁止在绑定层复制业务规则 |

Windows 的 `moondrop-player`、`moondrop-daemon`、`moondrop-ui` 分别保留播放器、宿主和界面职责。Win32/D3D11/WASAPI/DPAPI、Windows 文件及 Wintun 留在平台后端。Android 使用 Keystore、SAF、NDK C11/C++20、MediaCodec 和 Oboe。双方共用 URL/XML、配对、热键、能力、时钟、Opus/PLC 策略、文件偏移与摘要、票据和终端协议。

### 4.2 线程、所有权与取消 [AD-28]

| 所有者 | 允许的边界 | 回收契约 |
|---|---|---|
| Kotlin / Compose | 持有 Activity、Service、权限、通知、设备发现、Surface 和主线程 UI。UniFFI 只传控制命令及低频状态 | 生命周期回调投递代际事件，注销监听与句柄，禁止等待网络或无界 join |
| Rust Session Actor | 单一媒体会话所有者，管理身份、账户、路由、传输、状态机、租约、取消与 generation | 单一受控 Tokio runtime，禁止嵌套 `block_on()` 或持状态锁等待 JNI/UI |
| JNI 桥 | 处理 Surface、设备与平台签名。`JNIEnv` 仅当前线程有效，跨线程保存 JavaVM 和必要的全局引用 | 仅自行 attach 的线程负责 detach。局部引用不跨调用，全局引用在最后回调退出后删除，异常转错误值 |
| C ABI / Native | 以不透明句柄、带长度缓冲与版本化参数传递协议回调、编解码、实时音频及可选 USB I/O | 借用指针只在调用内有效，异步数据须复制到有界池或显式移交，分配方提供配对释放函数。禁止 Rust panic、C++ 异常穿越 ABI |

进程只加载一份具有全局状态的 moonlight-common-c。Native 内部直接执行 `AMediaCodec → ANativeWindow` 和 `Opus → SPSC → Oboe`。禁止逐音视频包走 Kotlin/UniFFI，高频鼠标用预分配批次。每个回调携带所属代，读取资源前验证并取得存活引用。关闭按输入中和、关闭新提交、取消并唤醒 I/O、隔离渲染、停止媒体、callback drain、释放句柄顺序执行。旧代回调只能归还自己的资源。超时隔离故障实例，禁止释放仍被访问的内存。

### 4.3 ABI 与 16 KB 页

`aarch64-linux-android` 的目标依赖图不得包含 Win32、D3D11、WASAPI、ConPTY 或 DPAPI。检查全部 Rust、C11/C++、Opus、Oboe、TLS、协议库和第三方 `.so` 的 arm64 架构、导出符号与动态依赖闭包。ELF 每个 LOAD 段至少按 `0x4000` 对齐，检查偏移与虚址同余。用 `zipalign -c -P 16 -v 4` 检查最终 APK 和拆分包未压缩原生库。运行时查询页大小，禁止 mmap 等假定 4096。分别在 4 KB 和 Android 15 的 16 KB 页设备上安装、冷启动、加载全部库并串流。参见 [Android 16 KB 页面指南](https://developer.android.com/guide/practices/page-sizes)。

## 5. 输入所有权、状态机与设备安全

### 5.1 统一门禁与五态机 [AD-11]

直接抽取 `moondrop-player/src/input/state_machine.rs`。Android 适配器补充 `first_frame_presented`、`window_has_focus`、`pointer_capture_granted`、`usb_interface_claimed`、`surface_generation`、`input_epoch`。只有当前会话和租约有效、对应 Surface 首帧已显示、窗口有焦点、状态为 Captured，才放行当前 epoch 的远端业务输入。相对鼠标另需实际捕获许可，独占 USB 另需接口已声明。安全释放事件走独立保留通道。

| 状态 | 进入与行为 | 退出 |
|---|---|---|
| `Captured` | 门禁通过后向远端发送。先判定本地热键 | 组合键满足立即 Peek，双击释放或失焦转本地，终止优先 |
| `BarPeekHold` | `LCtrl + LAlt` 同时满足即中和并临时展开浮栏，无额外长按计时。冻结此次触发组合，改绑不影响当前手势 | 打开子菜单进入 Locked，组合解除且无菜单时按焦点和捕获条件恢复 |
| `BarMenuLocked` | 菜单深度大于零，释放组合也保留菜单，只处理本地操作 | 逐层关闭，深度清零后若组合仍按住则回 Peek，否则按门禁恢复或留在本地 |
| `LocalReleased` | 关闭转发并归还 PointerCapture、USB，允许系统交互 | 用户点击有效画布请求恢复，消费此次点击，满足对应门禁后重入 Captured |
| `Stopping` | 任意状态收到终止时进入，冻结本代、拒绝新按下、执行一次中和和回收 | 本代终态，不接受迟到的焦点、触摸或捕获回调。新会话重新建状态 |

双击左 Ctrl 用单调事件时间。令两次按下、抬起为 `d1,u1,d2,u2`，均须满足 `20 ms ≤ ui−di ≤ 180 ms`，且 `d2−u1 ≥ 30 ms`、`d2−d1 ≤ 350 ms`。第二次抬起触发释放，自该时刻起冷却 250 ms，恰达边界可再次识别。Repeat 不计新按下。无效双击按共享状态机补送延迟单击，防止吞掉正常 Ctrl 组合。

所有权以 `(session_gen, input_epoch, source, device_generation, control)` 记录。一个远端键或按钮持有来源集合，首个 owner 发送 down，最后一个释放才发送 up。重复事件不增加 owner。拔出只撤销该设备来源，失焦等全局事件清除全部。中和时递增 epoch，丢弃未发送 down，按键盘和鼠标统一的 `forwarded_down` 逆序释放，清空延迟热键与手势，所有手柄发零并停震。抑制仍按下的物理键直到真实 up，旧 epoch 的排队事件不得重入。队列满时保留释放容量，断网无法送达时靠宿主租约到期清空。

### 5.2 指针、Esc、Back 与侧键 [AD-12]

- 对 `SOURCE_MOUSE` 或 `SOURCE_MOUSE_RELATIVE`，有焦点的 View 请求 `requestPointerCapture()`，仅 `onPointerCaptureChange(true)` 后启用相对输入。`onCapturedPointerEvent` 处理 MotionEvent，按时间累加 historical samples 和当前位移，左中右键按边沿发送，`AXIS_VSCROLL`、`AXIS_HSCROLL` 保留小数余量后换算协议高精度单位。
- `dispatchKeyEvent` 收到物理 `KEYCODE_ESCAPE` 才按门禁发送 `VK_ESCAPE`。ROM 因 Esc 等解除捕获时立即中和转 LocalReleased，提示点击画面恢复，禁止循环重抓。窗口失焦、分屏切换、锁屏、通知面板展开同样中和。
- Android 手势 Back 和普通 `KEYCODE_BACK` 依次收起 IME、关闭本地浮层、释放捕获或进行本地导航。API 33+ 接入 AndroidX Back dispatcher 和预测性返回，在确认返回时执行，取消手势不触发远端键。Home、Recent Apps 保持系统行为。
- 鼠标 `BUTTON_BACK`、`BUTTON_FORWARD` 分别映射 XBUTTON1、XBUTTON2，按设备、时间与边沿去重对应的 Back/Forward 键事件。禁止把系统返回合并为远端 Esc。
- 绝对指针和直触使用实际视频 crop、旋转及 letterbox 有效视口的逆变换，把有效区域两端映射到源像素边界，最终一步取整，目标误差 ≤1 源像素。黑边不发送点击。视口、旋转或折叠变化先取消旧指针并重建变换。

### 5.3 USB HID 可选增强 [AD-13] [AD-14]

默认使用标准 Android 输入。AOSP [UsbHostManager](https://android.googlesource.com/platform/frameworks/base/+/master/services/usb/java/com/android/server/usb/UsbHostManager.java) 过滤 Hub、HID Boot subclass 键鼠及所有接口均受限的复合设备。系统输入可用时 `UsbManager.getDeviceList()` 仍可能看不到设备。独占仅向实测通过的具体接口开放，不阻塞 MVP。

| 检查结果 | 返回状态与处置 |
|---|---|
| 无 USB Host 能力 / 系统未枚举 | `UnsupportedBySystem` / `NotEnumerated`，保留标准路径 |
| 拒绝或取消授权 / 无法声明 | `PermissionDenied` / `InterfaceBusy`，释放已打开资源 |
| 描述符不支持 / 复合接口无法隔离 | `UnsupportedDescriptor` / `CompositeDeviceRestricted`，明确原因，禁止猜测 |
| 已通过枚举、授权与描述符检查 | `ExclusiveReady`，等待用户选择和安全出口就绪 |
| 选中接口成功 claim 且确认 | `ExclusiveActive`，只处理已认领来源 |
| 拔插、超时或异常 | `Recovering`，中和、释放接口、关闭连接并重新探测 |

**权限与独占流程。** Android 12–15 每次插入生成 device generation，检查 `hasPermission()` 后按需 `requestPermission()`。API 31+ 显式设置 PendingIntent 可变性，使用包内明确组件和唯一请求标识，优先不可变，确需系统填充时仅用受限的显式 mutable 回调。禁止 mutable implicit PendingIntent。API 34+ 按广播来源声明动态 receiver 导出属性，包内授权回调不导出。核对回调设备、代际及实际权限，拔出立即废止旧请求。复合视频接口可能另需相机权限，纯 HID 不索要摄像或录音权限。蓝牙路径仅在实际需要时申请 `BLUETOOTH_CONNECT`。

读取 HID Report Descriptor，解析 Usage Page、Usage、Report Size/Count/ID、逻辑范围、符号位、相对/绝对字段、集合与各 ID 的位偏移。解析器在读取和分配前限制描述符字节数、集合深度、字段数、报告长度并检查乘加溢出。逐项验证 Boot 6KRO、左右修饰与重复、NKRO bitmap、多 Report ID、Consumer Page、12/16 位有符号鼠标、高精度滚轮、多侧键和无线接收器多 Logical Collection。未知报告、越界、私有加密格式或共享音频/手柄无法安全分离时拒绝独占。只 `claimInterface` 用户选中的已解析 HID 接口，不重置整机、不重设配置、不碰存储、音频或其他接口。独立 USB I/O 线程使用有界队列，记录实际事件率和 P95/P99 调度延迟，1000 Hz 仅作为测试目标。

**八项独立防锁死措施**均须具备，禁止依赖进程崩溃后的内核回收。

1. USB 解析器在所有转发之前识别本地释放热键，直接触发中和。
2. 保留始终可触达的屏幕安全区，覆盖层和编辑器不得遮挡。
3. 通知提供独立释放动作。无法提供该出口时不启用独占。
4. 独立 watchdog 检测输入线程失联并触发释放，不依赖故障队列。
5. 启用后要求短时本地确认，倒计时结束未确认自动归还。
6. Activity 失焦、后台、断流或 USB detach 主动中和并释放接口。
7. 认领期间屏蔽同一物理设备的 Android 标准重复事件，无法可靠归属时退回标准路径。
8. 结束后检查标准输入是否恢复，失败时提示重新插拔并保持触屏可用。

### 5.4 蓝牙、磁吸键盘与输入法 [AD-15] [AD-16]

解析顺序为 `USB HID Usage → 有效 evdev scanCode → Android keyCode + device source → 显式设备映射 → 未识别不注入`。`getScanCode()` 为零、厂商私有或被系统改写时继续下一级。最终发送 Win32 VK 与协议扩展标记。区分左右 Ctrl/Alt/Shift/Meta、主键盘和小键盘 Enter、E0、AltGr，覆盖日、韩、欧洲布局、Fn、厂商键、Caps/Num Lock 状态同步、多键盘热插拔和长按 Repeat。

被 ROM 截获的 Win、Alt+Tab、Win+D、Win+L、Ctrl+Shift+Esc 提供受控快捷键。Ctrl+Alt+Del 仅经授权的 `system/hotkey` 由 Windows `SendSAS` 处理。软键盘扩展行提供 Esc、Tab、Ctrl、Alt、Win、方向与 F1–F12。

物理直通、本地 IME、隐私输入三模式互斥。切换先中和并取消旧组合。死键由远端布局或本地 IME 单方处理。同一输入事务只产生一次正文或按键。`RemoteInputConnection` 只持有本地预编辑、局部选区、事务序号与已提交标记，批量编辑结束按序提交，禁止推断远端完整文本、密码框或光标。

| 操作 | 行为 |
|---|---|
| `setComposingText` / `setComposingRegion` | 只更新本地候选和合法预编辑范围，不发送中间拼音或候选 |
| `finishComposingText` | 仅提交仍未发送的当前预编辑一次并清空，重复结束为空操作 |
| `commitText` | 以最终正文替换预编辑，按编辑事务去重并一次提交，不按文本相等吞掉连续同字 |
| `deleteSurroundingText` | 按 UTF-16 范围先删本地预编辑，剩余的明确删除意图映射为远端 Backspace/Delete，禁止拆代理对 |
| `deleteSurroundingTextInCodePoints` | 按 Unicode 码点计数，避免按 UTF-8 字节或 UTF-16 单元误删 |
| `sendKeyEvent(KEYCODE_DEL)` | 与同一编辑事务的删除回调去重，完整配对 down/up |
| `performEditorAction` / `setSelection` | 显式映射 Enter、Tab 等，未知动作拒绝。选区仅限本地编辑区 |

先验证 UTF-16 代理对，正确处理 Emoji、ZWJ、组合字符与 CJK 候选，再将**标准 UTF-8 字节和字节长度**交给 `LiSendUtf8TextEvent`，禁用 JNI Modified UTF-8。限制单次和累计待发送字节，完整字符边界分段，队列满明确反馈，失焦时取消未提交内容。隐私输入由用户显式开启，使用密码输入类型和禁止学习标志，禁用预览、个性化学习、自动剪贴板与调试日志，退出清空临时区。

### 5.5 触屏、虚拟键与多手柄 [AD-17]

优先级从高到低为紧急释放、系统返回与本地菜单、虚拟键编辑、虚拟键与手柄、手势识别、远端触摸或鼠标。每根手指在 DOWN 时按 pointer ID 获得唯一 owner，持续至 UP 或 CANCEL，滑动不换控件。三指下滑呼出浮栏前取消竞争手势并释放远端左键，`ACTION_CANCEL` 全量中和。

- 默认触控板支持单指相对移动和轻点左键、双击按住拖拽、双指右键及双轴滚动。直触鼠标模拟按第 5.2 节换算。原生远端多点触控单独协商，模拟模式不得宣称支持原生多点。
- 提供手柄、FPS、办公预设。编辑器独占本地手势，按设备和应用保存版本化布局、位置、比例、透明度与 VK/手柄绑定。切换布局先释放原 owner。
- 最多四个稳定 slot，物理与虚拟设备按实际连接和启用状态生成 `gcmap`，无手柄时为零，禁止继承固定 `0x0001`。按轴范围、死区和 `AXIS_LTRIGGER/RTRIGGER` 归一化。拔出先发最后一帧全零再回收 slot，不重排其他设备。
- API 31+ 通过 `InputDevice.getVibratorManager()` 和 `InputDevice.getSensorManager()` 探测每只手柄的振子、幅值、陀螺仪与加速度计。仅实际具备双马达时分发非对称强度，震动携带有效期，断流、失焦、拔出或超时立即停止并注销传感器。

## 6. 耳机、低延迟音频与统一时钟

### 6.1 播放策略 [AD-18]

将音视频时间戳按本代流的共同起点映射到单调时钟。记录视频 `presentationTimeUs` 和实际呈现时刻、音频 presentation timestamp 对应的帧位置与时刻、已写帧、已播帧、实际采样率、Opus 解码后队列长度和 `audio_route_gen`。按实际播放头外推当前听到的媒体时间，分别统计应用 PCM 排队和设备在途帧，禁止重复计入。周期记录同一时刻的 `ΔAV = 已呈现视频媒体时间 − 已播放音频媒体时间`，正值表示声音落后。时间戳暂不可用时标明估计或未知，重连、跳时或换设备重置基准，用平滑校正处理长期漂移。

| 模式 | 调度决策 |
|---|---|
| 游戏低延迟（默认） | 视频尽快呈现，丢弃已解码的过时输出。提示无线音频可能滞后，不为追平蓝牙而默认延迟约 200 ms |
| 影音同步 | 按音频实际播放头调度视频，在有界缓冲内平滑推迟较早画面，超过预算时丢过期输出并重新对齐。缺乏可靠时钟时回到低延迟调度并提示 |

A2DP 的 150–250 ms 仅为估算示例，实际可能更长。HUD 区分系统播放头估算与外部实测声画差。

### 6.2 输出协商、解码和 PLC [AD-19]

以 Oboe 请求 AAudio、`Usage::Game`、立体声、48 kHz、Float32。按 `LowLatency + Exclusive → LowLatency + Shared → Shared + 原生采样率与格式适配` 尝试。每次打开读取实际 sharingMode、性能模式、采样率、声道、格式、设备 ID 和 `framesPerBurst`。初始目标两个 burst，按 xRun 增加至设备容量上限。应用 PCM 队列以 100 ms 为初始硬上限，按实际采样率换算帧数，超限丢最旧完整 PCM 并记数。该值为移动端初始设计预算，须经 A-AUD03 校准。

| Opus 帧长 | 48 kHz 每声道样本 | 验证要求 |
|---|---:|---|
| 5 ms | 240 | 当前 SDP 常规协商 |
| 10 ms | 480 | 当前 SDP 常规协商 |
| 20 ms | 960 | C bridge 兼容能力，单独注入验证，不能假定常规 SDP 提供 |

以 `moondrop-player/csrc/bridge.c`、`protocol-src/src/SdpGenerator.c` 为准。将配置变更、普通包和 `decodeAndPlaySample(NULL, 0)` 丢包标记按原回调顺序放进同一队列。唯一解码线程在缺包的准确位置按当期帧长执行 Opus PLC，再处理下一包，完成重采样、声道与格式转换后写入预分配 SPSC。实时 callback 只读当前代 PCM 或补零，统计 underrun，禁止分配、阻塞锁、网络或 JNI。暂停后清除积压，不补播陈旧声音。

### 6.3 原子七态机与防外放 [AD-20]

音频管理线程独占 stop、close、reopen 和状态转换。实时线程读取包含状态、输出许可与 route generation 的原子快照。任何失焦、断开或 noisy 事件先撤销许可，管理线程再处理请求。旧代回调不能重开输出。`AudioDeviceCallback` 与 Oboe `onErrorAfterClose` 只投递合并的重建请求，禁止回调内直接重建。

| 状态 | 事件与转换 |
|---|---|
| `Stopped` | 用户开始且具备资格才进入 Opening，默认静音 |
| `Opening` | 申请 `AudioFocusRequest`、打开流并确认实际输出。焦点延迟或失败进入 FocusSuspended，设备未确认保持闭门 |
| `Playing` | 仅焦点已授予、安全路由已确认、同代 PCM 有效才放音。焦点变化、路由变化或停止立即关门 |
| `FocusSuspended` | `LOSS_TRANSIENT`、`LOSS_TRANSIENT_CAN_DUCK` 保守暂停并清队列。永久 `LOSS` 放弃焦点并关闭。`GAIN` 重新确认代际、设备和用户许可 |
| `RouteChanging` | 切换或断连时递增代际，关闭旧流、清 PCM、重置时钟，重新协商。原耳机转扬声器或路由未知进入 MutedAwaitingUser |
| `MutedAwaitingUser` | `ACTION_AUDIO_BECOMING_NOISY` 到达立即静音并锁存，焦点恢复不能解除。用户确认扬声器或确认安全耳机后重新 Opening |
| `Closing` | 任意态停止时禁止新回调、排空关闭并放弃焦点，回 Stopped |

覆盖 3.5 mm、USB-C DAC、A2DP 和 LE Audio。API 31+ 未获焦点不得先播，targetSdk 35 请求时须应用位于顶部或有合规 FGS。来电结束只在新门禁通过时以约 5 ms 淡入。v1.0 不主动设置 `MODE_IN_COMMUNICATION` 或调用 `startBluetoothSco`，其他通话应用仍可影响全局路由。不能承诺外部 DAC 切换绝无爆音。

### 6.4 v1.1 独立上行 [AD-21]

v1.0 仅保留 `AudioUplink` 接口，`capabilities() → UplinkCapabilities`、`start(UplinkConfig) → Result<()>`、`stop()`，默认不可用。v1.1 需显式用户开启、独立授权和协商、采样时间戳、Opus 编码器、加密通道、拥塞与丢包策略，禁止混入下行 PCM 回调。优先本机或 USB 麦克风，用户明确选择蓝牙通话麦并知晓音质变化后才切换通信设备，LE Audio 双向另测。Android 14+ 遵守 `RECORD_AUDIO`、使用期间权限、前台启动和 microphone FGS 限制。撤权、停止及断流立即关闭采集，Windows 虚拟麦驱动和上行协议单独版本化验收。

## 7. 零拷贝视频、Surface 与 Android 生命周期

### 7.1 解码输入和七态恢复 [AD-22]

`AMediaCodec → ANativeWindow → SurfaceView` 直接输出，不经 CPU 回读像素或额外纹理中转。按 `protocol-src/src/Limelight.h` 的片段类型重组完整访问单元，同一单元使用一致 PTS，禁止把每个 NAL fragment 当成独立帧。压缩数据的有界拷贝不计作解码图像回读。

| 编码 | 初始化数据 |
|---|---|
| H.264 | `csd-0 = SPS`，`csd-1 = PPS`，参数集各带合法 Annex B start code |
| HEVC | `csd-0 = VPS + SPS + PPS`，各参数集带 start code，按序拼接 |
| AV1 | 按 Android decoder 要求处理 AV1 配置记录和 Sequence Header OBU，不套用 H.26x NAL 拼接 |

默认在 configure 时提供 CSD，同一初始化过程不得再用 `CODEC_CONFIG` 重复提交。需要运行期配置的后端只选后一种策略。按流格式缓存有效参数集，flush 后若 codec 丢失配置则重新建立配置周期。

| 状态 | 转换规则 |
|---|---|
| `Unconfigured` | 获得本代流配置和有效 Surface 后进入 WaitingForCsd |
| `WaitingForCsd` | 收齐并校验参数集、尺寸与 profile，执行 configure/start，成功进入 Configured |
| `Configured` | 确认输出目标和代际，进入 WaitingForIdr，已有有效随机访问单元可立即使用 |
| `WaitingForIdr` | 合并并限频请求关键帧，丢弃依赖旧参考链的单元。收到并成功提交有效 IDR（AV1 对应可独立解码关键帧）才进入 Decoding |
| `Decoding` | 正常送完整访问单元和呈现输出。丢参考帧或输入缓冲不足导致依赖链不再可信时返回 WaitingForIdr。格式或目标不兼容则重配 |
| `Reconfiguring` | 递增 codec_gen，隔离旧输出，按分辨率、profile、bit-depth、格式及目标重建，恢复 CSD 后强制等待新 IDR。重建失败保持等待并有界重试，耗尽后终止 |
| `Stopping` | 终止优先，拒绝新输入，排空回调，释放 codec 与窗口，回到 Unconfigured |

同步提交失败使用 `DR_NEED_IDR`，异步丢参考或重建由会话所有者调用 `LiRequestIdrFrame()`，合并重复请求。过载可丢已解码的过时输出，禁止随意跳过压缩参考帧。无法保证依赖完整时必须重新同步。

### 7.2 Surface 独立生命周期 [AD-23]

每次异步入队捕获 `(session_gen, codec_gen, surface_gen)`，分别标识连接、解码实例和显示目标。三者独立递增，输出提交和首帧确认必须三者都匹配。单一串行生命周期所有者处理断流与旋转竞态、后台、折叠、分屏、锁屏、Compose 导航、外接显示变化及 ROM 资源回收。

1. `surfaceDestroyed()` 入口关闭旧代输出和输入，清除首帧标记，中和输入。撤销旧窗口访问令牌，阻断新访问并与正在提交的渲染线程完成隔离。**回调返回前必须已停止访问旧 Surface**。
2. 只在受控短临界区内交接窗口，禁止主线程持锁等待网络或无限等待 codec 退出。故障时隔离渲染实例，不能把等待超时当作访问已停止。释放本代持有的 `ANativeWindow` 引用，旧回调仅释放其旧资源。
3. 仅当已有兼容、有效的新 Surface 时尝试 `AMediaCodec_setOutputSurface`。API 31–35 禁止假定传入 `nullptr` 可通用 detach。无新目标或切换失败时停止旧 codec，待目标可用后重建。
4. 重置视口、时钟和帧率请求，恢复 CSD，请求 IDR。当前三代的实际首帧呈现后才重新检查输入门禁。会话已停止或租约失效时不得因 Surface 恢复而重启。

### 7.3 能力矩阵、色彩与帧率 [AD-24] [AD-25]

通过 `MediaCodecList(REGULAR_CODECS)` 筛选 `isHardwareAccelerated && !isSoftwareOnly` 的具体 decoder。按 decoder、SoC、驱动、当前显示与目标组合记录下表各维度，未知能力默认关闭。

| 维度 | 启用证据 |
|---|---|
| codec / profile / level / 尺寸 / FPS | H.264、HEVC Main/Main10、AV1 Main 的具体组合须经过能力查询、configure/start 和真实输出 |
| bit_depth / chroma_format | 8-bit、10-bit 与 4:2:0、4:4:4 分别验。MVP 只开 4:2:0 SDR，`yuv444=false`。只有端到端实证才提供 4:4:4 选项，不隐式切软解 |
| transfer_function / color_primaries / color_range | 核对流中实际传递函数、原色、范围和输出格式，10-bit SDR 不触发 PQ |
| host_dynamic_range_mode / display_hdr_capability | 分开记录宿主实际模式、Surface 链路和当前 Display 的 HDR 能力，不能用用户偏好填充探测值 |
| 低延迟 | 查询 `FEATURE_LowLatency` 再尝试 `KEY_LOW_LATENCY=1` 并实测。私有键仅按型号、驱动白名单开启，失败退回标准配置并保留诊断 |

HDR10 必须同时具备宿主实际提供、指定 decoder 支持目标组合、Surface 链路支持、当前 `Display.HdrCapabilities` 包含 `HDR_TYPE_HDR10`、真实色彩信令匹配、HDR 元数据有效六项证据。配置 BT.2020、ST2084、10-bit 输出和 `Window.colorMode = COLOR_MODE_HDR`。切回 SDR、切屏失配或退出时还原 `COLOR_MODE_DEFAULT`，重新协商并验证颜色，禁止直接把 PQ 当 SDR 显示。

**跨网起始码率。** 仅已确认的 LAN 沿用原有 LAN 档位。其他路径按 `StreamPreset::wan_bitrate_kbps()` 选择下表的 WAN 自动起点，显式视频码率覆盖自动值，仍受中继上限约束。单位为十进制 Mbps，写入 kbps 时乘 1,000。

| 预设 | FPS（按列内顺序） | WAN 起始码率（Mbps） |
|---|---|---|
| 1080p | 30 / 60 / 90 / 120 | 8 / 12 / 16 / 20 |
| 1440p | 60 / 90 / 120 / 144 / 165 | 18 / 24 / 30 / 34 / 38 |
| 2160p | 60 / 90 / 120 | 30 / 38 / 45 |

自建 BGP 中继以 10–15 Mbps 为目标。`cloud_relay_max_bitrate_kbps` 缺省 12,000，用户范围 2,000–50,000，保留旧配置显式值。中继与未知路径取视频目标和上限的较小值，`resolve_relay_fps(requested_fps)` 取请求帧率与 60 的较小值，保留 30 FPS 请求。另计音频、封装和两层 FEC 的实际开销，容量不足时下调视频预算。

**编码与色度。** `effective_encoder_profile(is_lan)` 在 LAN 保留原档。WAN 仅把 `UltraSharp` 映射到 `WanStable`（线值 `wan_stable`，显示“跨网稳态（抗丢包低突发 VBV 5%）”），保留 `Balanced`、`WanStable`、`EsportsLowLatency`。稳态档采用均衡档参数，将 `nvenc_vbv_increase` 设为 `5`，按实际编码器核验突发。LAN 的 `effective_yuv444` 取 `yuv444`，WAN 要求 `yuv444 && wan_yuv444`，后者默认关闭。跨网 HEVC/AV1 默认 4:2:0，显式开启仍受上表硬件能力及 MVP 限制。

对稳定源向 `Surface.setFrameRate` 提交精确帧率、`FRAME_RATE_COMPATIBILITY_FIXED_SOURCE` 和 `CHANGE_FRAME_RATE_ONLY_IF_SEAMLESS`。系统可能因温度、功耗或其他 Surface 忽略请求。监听 Display 变化，按实际显示节奏调度，暂停仍可见时清除请求。持续过载先降码率、分辨率或重协商 FPS。

| 目标 FPS | 60 | 90 | 120 | 144 | 165 |
|---|---:|---:|---:|---:|---:|
| 每帧预算（ms） | 16.67 | 11.11 | 8.33 | 6.94 | 6.06 |

HUD 与验收分列协商输入 FPS、decoder 输出 FPS、Surface 实际呈现 FPS、屏幕刷新率、丢帧、解码与显示延迟 P95/P99、热降频和刷新率变化。无法测量呈现时报告未知，禁止用请求值或解码值代填。

### 7.4 前台服务与后台宽限 [AD-26]

| 工作所有者 | 服务类型 | 启用与结束条件 |
|---|---|---|
| StreamService | `mediaPlayback` | 用户发起且持续播放，符合外设交互条件才可附加 `connectedDevice`，播放结束撤销对应类型 |
| DeviceSessionService | `connectedDevice` | 实际持续外设交互且具备系统认可的前置权限或 USB 授权，只有 INTERNET 不足 |
| TransferService | `dataSync` | 仅活跃文件同步，完成、取消或预算耗尽即停止 |
| TerminalSession | 默认前台交互 | 独立评估合法后台条件，不借用播放或文件同步服务，条件不足关闭会话 |
| MicService（v1.1） | `microphone` | 用户主动录音且使用期间权限有效，停止即释放 |

Manifest 仅按功能声明 `android.permission.FOREGROUND_SERVICE`、`FOREGROUND_SERVICE_MEDIA_PLAYBACK`、`FOREGROUND_SERVICE_CONNECTED_DEVICE`、`FOREGROUND_SERVICE_DATA_SYNC` 和 `POST_NOTIFICATIONS`。v1.1 增加 `FOREGROUND_SERVICE_MICROPHONE` 与 `RECORD_AUDIO`。多类型须逐项满足，不为保活申请无关权限。

- Android 12 / API 31 起从前台用户操作启动并及时 `startForeground`，遵守后台启动限制。捕获 `ForegroundServiceStartNotAllowedException` 与 `SecurityException`，无法合法继续时回收。
- Android 13 / API 33 覆盖通知授权、预测性返回及任务管理器停止。拒绝通知仍按系统要求提交 FGS 通知，应用内保留断开入口。通知提供当前设备和一键断开，不显示敏感内容。
- Android 14 / API 34 逐项核对 Manifest 类型、对应权限与运行时前置条件，持续复核工作是否仍满足。
- Android 15 / targetSdk 35 遵守音频焦点和开机启动限制。后台 `dataSync` 按应用同类型合计通常每 24 小时 6 小时预算管理，`onTimeout()` 立即停止工作、保存可验证进度并及时 `stopSelf()`，禁止轮换服务续期。

失焦立即中和、停震、释放 USB，停止向无效 Surface 输出。后台默认宽限上限 5 分钟，可缩短，受服务合法性、系统限制和宿主租约共同约束。条件不满足即断开。保留期间维持必要收包、PING、控制和授权续租，暂停媒体消费时有界丢弃，避免堆积。低流量暂停须双方新增 pause/resume 协商，不能假设暂停渲染即可长期持有控制。返回前台重验身份、租约、焦点和 Surface，按第 7.2 节恢复。到期停止续租并显式释放。

**禁止依赖 `onDestroy()`。** Windows 独立执行租约到期和撤销，进程被杀、网络中断、任务管理器停止后即使没有客户端回调，也须终止匹配会话、中和输入、释放控制权并恢复桌面。

## 8. 文件投递、共享盘、双模式终端与辅助能力

### 8.1 SAF 数据源与恢复 [AD-31]

Kotlin 通过 `OpenMultipleDocuments`、`OpenDocumentTree` 或用户选择的写入目标取得最小必要 URI 权限。`content://` 可能是云端流、管道或虚拟文件，`OpenableColumns.SIZE` 允许为空。禁止将 URI 拼为文件路径或假设 `virtual_tar.rs` 的目录和 Seek 前提成立。

```text
TransferSource
  capabilities() → SourceCapabilities { seekable, reopenable, stable_version, ... }
  size() → Option<u64>
  open() → Result<SourceReader>
  read_at(offset: u64, buf: &mut [u8]) → Result<usize>
```

能力必须实测，随机读取不可用时 `read_at` 返回明确的 Unsupported。Kotlin 持有原 ParcelFileDescriptor（PFD），`dup` 后原件与副本各由一方关闭，`detachFd` 则将唯一关闭责任转交 native。重复描述符可能共享文件偏移，随机读使用可用的定位读或串行访问。Provider I/O 在专用可取消工作线程运行，使用 CancellationSignal、关闭句柄和截止时间解除阻塞。持久化只接受 provider 授予的 URI 权限，重启重查，失效后暂停并让用户重新授权、再验证源。

| 来源 | 传输及断点决策 |
|---|---|
| 已知长度，可 seek | 直接按块读取，核对同一版本后按服务端确认偏移恢复 |
| 已知长度，不可 seek | 首次顺序发送。能重开且确认为同一内容才可从头读取、校验并跳到断点，否则重新开始 |
| 未知长度，可重开 | 先有界计数并记录摘要或稳定版本，重开核对，变化即拒绝恢复 |
| 未知长度，不可重开 | v1 默认明确拒绝，用户确认且空间预算足够才允许限额暂存。未知长度流式传输须新版本协商 |
| SAF 目录 | 先冻结排序、规范路径、长度、版本和摘要的 manifest，再生成可重复的虚拟归档，任一成员改变时废止旧断点 |

遍历前设置时间、空间、目录深度、条目数和并发上限，超限、取消或可用空间不足时停止，禁止默认缓存整个大文件。统一 `path_guard` 拒绝绝对路径、穿越、Windows 保留名称、尾点和尾空格，检测 Unicode 规范化与大小写冲突，按显式冲突策略处理，禁止静默覆盖。

普通投递使用固定证书 h2 `/p2p/v1/sessions`。以 `transfer_id`、`kind`、`display_name`、`total_size`、`chunk_size`、可选 `expected_sha256` 和 `conflict_policy` 建立会话。验证 `session_id`、`resumed`、协商块大小与 `received_offset`，只推进已确认且在长度内的偏移。续传重验目标、源版本、已传前缀和摘要状态，不确定时重算或重开。完成时核对 SHA-256、`bytes_written` 与最终落点。共享盘列表、建目录、读写和下载使用独立 QUIC/h2 共享协议，按对端、协议、对象版本和会话隔离恢复记录，禁止套用投递断点。

下载先创建 MediaStore `IS_PENDING=1` 条目，写完关闭、核验长度与摘要后单次更新 `IS_PENDING=0` 原子发布。失败删除本次未发布项，崩溃恢复先对账。SAF 按 provider 能力使用临时文档和校验后重命名，不能保证原子可见时提前告知并选择安全目标，禁止把半成品标记为完成。

### 8.2 Mode A 唯一权威线协议与授权 [AD-29]

**生产 v1 以 `moondrop-core/src/crypto.rs` 的 `TerminalTicketClaims` 和 `moondrop-daemon/src/terminal_mgr.rs`、`quic_transport.rs` 的握手为准。** 协调站签发见 `moondrop-coord/src/routes.rs`，帧编解码见 `moondrop-terminal/src/protocol.rs`。抽取到第 4 章共享实现，Windows 和 Android 共用同一份编码、验签、exporter 绑定、Open proof、状态机及黄金向量。隔离 `moondrop-terminal/src/ticket.rs` 的 `TerminalTicketV1`。禁止混用其 `account_id`、`scope=terminal.open`、nonce、票据内 shell/SID 或签名域。新增票据字段、SID、shell 或设备证明绑定的线格式须显式升版，禁止修改 v1 语义。

**预授权。** 新装及旧配置缺字段时 `TerminalHostPolicy.enabled=false`。主机按账户、来源设备 ID、已注册身份、目标设备、目标 Windows SID、允许的 shell、policy generation 和解锁状态独立预授权。普通控制、文件投递和探路票据都不授予终端权限。仅在匹配的交互用户上下文启动非提权 PowerShell 或 CMD ConPTY，禁止 SYSTEM 或 Session 0。

1. `POST /api/v1/terminal/ticket` 获取 Ed25519 票据。v1 字段为 `purpose="terminal", user_id, source_device_id, target_device_id, jti, iat, exp, revocation_gen`。签名对象为 `moondrop-terminal-v1` 字节、单个零字节、原始 JSON payload 的顺序拼接。线格式为 `moondrop-terminal-v1.<payload>.<signature>`，两段使用无填充 Base64URL。校验签名、用途、用户和设备、非空 jti、`iat ≤ now < exp`、`1 ≤ exp−iat ≤ 60 s` 及撤销下限，拒绝未知字段和重放。
2. 独立取得探路票据，固定 daemon 证书执行 h2 ping，核对设备与 `terminal_ready`。使用 `ping.quic_port` 建立 QUIC TLS 1.3，ALPN `moondrop-terminal-v1`，出示已登记的 Android 设备证书。**宿主主动打开双向流，Android 调用 `conn.accept_bi()`**，禁止客户端抢开首流。
3. 服务端 `Challenge` 包含 `challenge_id, nonce_b64, tls_binding_b64, expires_at`。校验一次性挑战及有效期，解码 32 字节 nonce，从当前 TLS 会话按 `EXPORTER-moondrop-terminal-v1` 导出 32 字节非零 exporter。客户端用 exporter、已固定的服务端证书指纹与 nonce 重算 `compute_tls_binding`，不盲回显。
4. 客户端 `Open` 发送 `ticket, challenge_id, nonce_b64, tls_binding_b64, open_binding_b64, proof_pubkey_b64, proof_sig_b64, shell, cols, rows`。`compute_open_binding` 绑定 nonce、exporter、原票据 SHA-256、shell 标签和网格。Ed25519 proof 另绑定客户端证书指纹。两者按共享函数各自的域和字节序生成。宿主核对来源登记、mTLS 叶证书、已可信绑定的 proof 公钥及签名，不接受请求自报公钥单独证明身份。
5. 一次性消费挑战和 JTI，原子占用会话配额，把 `Opening` 纳入撤销集合。进程启动前、创建后、发送 `Ready` 前复核 `account_epoch + policy_epoch + desktop_epoch`。锁屏、切用户、撤权或代际变化时关闭旧 shell、释放配额并阻止 Ready。只在 Ready 后接收交互，响应含 `session_id, session_token, shell, cols, rows, pid`，令牌不得落日志。`Denied` 直接结束。

**QUIC 帧格式和背压。** 每条已认证双向流使用一个 codec，16 B 帧头按下表排列。每个方向从 0 开始严格加 1，握手转 Live 时不重置，拒绝跳号、回绕和非法方向。

| 字节偏移 | 字段 | 规则 |
|---|---|---|
| 0 | version u8 | 1 |
| 1 | kind u8 | 0x01–04 依次 Challenge、Open、Ready、Denied，0x10–17 依次 Stdin、Output、Resize、Exit、Close、Ping、Pong、Error |
| 2–3 | reserved | 必须全零 |
| 4–7 | payload length u32 | 大端，非零，分配前验限 |
| 8–15 | sequence u64 | 大端，收发独立 |

- 客户端发送 Stdin、Resize，服务端发送 Output、Exit，双方可 Ping/Pong、Close 或 Error。Stdin/Output 为最多 64 KiB 的原始数据，其余控制载荷最多 16 KiB。Resize 恰为 4 字节，即大端 u16 列和行，范围 2–500 列、1–300 行。其他控制载荷为 JSON 对象。
- 写队列按字节计费，上限 1 MiB，满时向生产者施加背压，不丢半帧。写阻塞 10 s 关闭，心跳间隔 10 s、超时 30 s，空闲 15 min、最长 8 h，每目标最多 2 个会话。非法帧、截断或半帧读取被取消必须关闭 transport，读写任务互相取消并回收，禁止复用。

**备用传输判定。** 仅 `TransportUnavailable`（未公告 QUIC、UDP 不可达或握手前纯网络超时）且未产生不确定副作用时，允许同等身份验证的 TLS 1.3 mTLS + ALPN `http/1.1`。按现有 `/p2p/v1/terminal/challenge`、`/open`、会话 io/resize/close 接口重新完成同连接 exporter 绑定，不能按 h2 或直接套用 QUIC 帧。`AuthenticationFailed`、`ProtocolViolation`、`Denied` 均禁止回退，包括证书、非法挑战、nonce 和 exporter 异常。Open 发出后丢失 Ready 属 `OutcomeUnknown`，先对账并清理，禁止自动重开或转 SSH。

### 8.3 Mode B 本机 SSH [AD-30]

Android 交互用户侧运行 `russh`，不依赖 Windows 路径、`race_tcp()` 或仅进程内 HashMap。两模式共享 `VtTerminal` 的 ANSI 16/256/真彩、CJK 双宽处理，禁用 OSC 52、超链接及远端标题控制。Mode B 必须由用户单独选择，Mode A 失败不得取用已存 SSH 密码。

| 注入接口 | 契约 |
|---|---|
| `StreamConnector` | 对 MoonDrop 设备经第 2 章路由取得 TCP stream，普通主机按明确目标连接，支持取消与超时 |
| `HostKeyStore` | 持久化可信主机密钥。设备以 `device_id + 实际远端 ssh_port` 为键，普通主机以 `canonical_host + 实际远端 ssh_port` 为键。禁止 pin `127.0.0.1:随机桥接端口` |
| `SshCredentialProvider` | 从受控内存或 SAF fd 读取私钥。密码、私钥口令及需保存的秘密用 Keystore AES-256-GCM 保护，按账户隔离并清零临时明文 |

TOFU 首连在发送用户凭据前展示算法和指纹，用户核对确认后再进行认证，认证成功后才保存首次信任记录。重启后复验。密钥变化拒绝连接，要求独立重新信任，禁止静默覆盖。

### 8.4 剪贴板、电源与唤醒 [AD-32]

剪贴板读写独立授权。MVP 手动收发，完整版本仅在页面可见且有焦点、用户开启对应方向时自动同步。后台停止读取，远端内容可由用户回到前台后手动接受。仅文本，按 UTF-8 字节上限 1 MiB 拒绝超长内容，以内容摘要和来源 ID 去重，禁止同步历史。隐私输入关闭自动同步并清除待发送文本。

远程锁屏、重启、关机、系统快捷键和 WOL 分别按能力与授权展示，破坏当前会话的动作需明确用户意图，结果未知不自动重放。WOL 需目标支持并已配置唤醒，且可达同一二层网络、有同 LAN 代理节点或明确支持的远程唤醒服务。Mesh 默认不转发 UDP 广播。仅发出数据包不表示设备已唤醒，须以重新探路确认。

## 9. 许可证、实施门槛与 Windows/Android 联合验收

### 9.1 GPLv3 归档与产品白标双轨验收 [AD-33]

**许可证轨。** 编码前核对 `protocol-src/LICENSE.txt`（GPLv3）、`patches/capture/README.md`、原生依赖及 Android 应用的许可证兼容性。Android 直接链接 moonlight-common-c，不能直接套用 Windows 独立 capture 进程的分发结论。明确组合分发范围、对应源码提供方式及取得入口，保留上游版权、许可证与修改声明。逐发布版本归档对应源码、上游提交和校验值、补丁、依赖锁、工具链、构建与安装说明、SBOM、可复现构建记录及签名产物摘要。发布前复核源码实际可得性与许可证义务，未解决则阻断分发。

**白标轨。** 在签名前后检查 APK 及拆分包、`AndroidManifest.xml`、`classes*.dex`、`resources.arsc`、`lib/arm64-v8a/*.so`、资源、图标、UI、通知与日志。检索 Moonlight、Apollo、Sunshine、EasyTier、RustDesk、Qt6 和“备用应急通道”等原品牌或旧文案，逐项定位并留存结果。产品品牌面要求零命中。法定声明及对应源码中的必要归属独立登记路径、依据和版本，逐项复核，禁止批量豁免或删除法定信息。两轨各自通过才能发布。

### 9.2 Phase 0–6 推进顺序

| 阶段 | 工作与退出条件 |
|---|---|
| Phase 0 设计冻结 | 按本规范九章确定运行模式、端点、首配、身份与轮换、签名、终端权威、输入、媒体生命周期及 SAF 恢复。核对第 2–3 章全部决策、实际协议字段和安全回退条件，确认许可证边界 |
| Phase 1 Windows 信任边界 | 先完成下述宿主加固、旧客户端兼容策略与定向回归，未经验证的高权限能力保持关闭 |
| Phase 2 Rust Core 抽取 | 按 S1–S7 抽取并集成。Windows 协议黄金样本继续通过，Android 依赖闭包干净，URL、票据、输入和能力协商同源，同一补丁集生成双方 C 对象 |
| Phase 3 高风险验证 | Spike A 和 Spike B 均须真实互通、有失败场景与回收证据。任一未通过，暂停大规模 UI 与高级控制开发 |
| Phase 4 Android MVP | 交付第 1.2 节 MVP 全部能力，验证真实首帧、标准输入、耳机切换、安全断开与宿主回收。可选 HID 独占不作为 MVP 前置 |
| Phase 5 完整 v1.0 | 依次交付 SAF 单文件、续传与目录 manifest、h2/QUIC 共享盘、Mode A、Mode B、虚拟键与多手柄、白名单 HID、HDR10/AV1/高刷、折叠屏/多窗口/OEM 适配 |
| Phase 6 联合验收 | 执行第 9.4–9.5 节，审查真实设备证据、授权失败路径和两轨发布档案。v1.1 另行验收 |

Phase 1 的 P0 包括 WA-01/02 权限拆分和离线范围、WA-03/04 终端默认关闭与证明绑定、WA-05/06 双站单写和安全复制、WA-08/09 capture 稳定身份与控制租约、WA-11 隐私桌面禁止静默回退、WA-14 Windows 用户变化立即轮换 IPC 凭据。P1 覆盖 WA-07/10/12/17 备份、取消、撤销竞态与轮换，以及 WA-15/16/18/19 播放器回收、路由和能力实测。终端另按 WA-13 验证回退分类。新旧协议组合必须明确支持或拒绝。

Phase 2 分工为 S1 core DTO 与能力版本，S2 stream-core NVHTTP 和配对，S3 stream-core 输入及视频协商，S4 mesh/userspace，S5 terminal 线协议、授权和 SSH，S6 client-core 协调站、传输与共享盘，S7 mobile-ffi 和 native-player 生命周期。接口统一冻结，后续编码使用隔离工作区、一文件一写入者，集成后运行同一批跨平台样本。

### 9.3 两项先行验证

**Spike A · 无 TUN 真机互通。** 真实 Android 与 Windows capture 完成 `EasyTier userspace → 固定证书 h2 ping → NVHTTP 首配 → rtspenc → 动态 SETUP → 音视频 UDP → ENet 输入 → QUIC 共享盘 → QUIC 终端`。覆盖默认端口、修改 capture base、模拟非默认 SETUP 媒体端口、VPN 开关、UDP 不可达、IPv6-only、Wi-Fi/蜂窝切换、P2P 转中继、虚拟 IP 变化。记录每流虚拟源、端口、Ready 与首个 PING 顺序、PMTU、峰值队列和资源计数。同设备连续建连回收 100 次，无系统 TUN、无残留桥、流内端点稳定、长时间高码率无持续积压。任何放宽证书或 URL 校验的结果作废。

**Spike B · Keystore NVHTTP。** 用真机不可导出的 RSA-2048 和稳定 X.509 完成外部配对签名、NVHTTPS 客户端认证、正确 SPKI 核验，设备重启后复用配对。覆盖配对与 TLS 签名算法差异、客户端密钥失效、宿主换证、错误身份、取消、超时、409、权限授予失败及分支部分成功。检查双分支汇合、无残留授权、无明文私钥、无迟到提交、重新注册或重配可恢复。两个 Spike 均须提交脱敏时序和失败证据，模拟器或单元测试不得替代真机结论。

### 9.4 联合验收矩阵（31 项）

台账 Phase 6 实列 30 个唯一编号，全部保持原义。第 31 项沿用 v1.0-draft 的 `A-BRAND01`，单列产品白标检查，`A-REL01` 保留完整发布门槛。下表均为待执行标准。每项记录 Android 与 Windows 构建、设备、测试条件、预期与实测、脱敏证据位置和结论。未执行标为未测，硬件不支持须记录安全拒绝并在支持设备补测成功路径。

**跨运营商补充取证。** 下列场景并入原有编号，在相同设备、源画面和带宽下对照跨网 UDP 限速、丢包、抖动与正常链路。记录配置、解析值、实际路径、有效吞吐、修复前后丢包、线速开销和延迟 P95/P99。无实测数据时保持未测。

- **A-NET01 / A-NET04** 覆盖第 2.4 节三行、两种生产传输下的强制中继、缺许可及空节点拒绝。核对回环隔离、TCP 中继拨号、P2P 转中继及 Unknown 限额。
- **A-NET03 / A-FILE02** 交叉切换 KCP 和 UDP FEC，验证 UDP 对端发起、单边请求、重新协商、TCP 抑制和文件完整性。分开留存 KCP 构建能力、实际代理流量与配置证据。
- **A-VID01 / A-VID03** 逐档核对 LAN 与 WAN、1080p60 起点 12 Mbps、四档视频 FEC、外层生效时自动 10% 和手动 10%–40% 优先。验证稳态 VBV 5%、4:4:4 双开关与硬件门槛，中继 30/60/120 FPS 请求分别得到 30/60/60 FPS 上限，并核对宿主与实际呈现值。

| 编号 | 场景 | 通过条件与证据 |
|---|---|---|
| A-NET01 | 无 TUN DataPlane | 真机 h2、TCP、UDP 可达，VPN 槽与系统路由不变，隔离测试模式无外网 |
| A-NET02 | 非默认 RTSP、媒体端口 | 改 base 及动态 SETUP 后音视频、ENet 互通，音频 Ready 早于通知和首个 PING |
| A-NET03 | UDP 生命周期 | 连续 100 次重连，每流虚拟源稳定，旧代包被拒绝，socket、任务和桥表无残留 |
| A-NET04 | Clash、全局代理、锁定 VPN | 能力和限制如实显示，失败可解释，无违规旁路，换网废止旧代，Unknown 不冒充 P2P |
| A-NET05 | QUIC PMTU | IPv6、VPN、Mesh 下验证 1200 字节 Initial，可达时正常传输，不可达按业务安全回退 |
| A-SEC01 | 真实首配 | flush 后才派发 PIN，同代双成功才提交，取消、409 和部分失败无孤立授权 |
| A-SEC02 | 身份与加密异常 | daemon 指纹、capture SPKI、server ID、RTSP host/port、明文及缺加密能力全部拒绝 |
| A-SEC03 | 撤销 | 撤销后禁止新控制和终端，旧租约停止，普通文件权不能代授配对、剪贴板或电源权 |
| A-SEC04 | Keystore | 验证不可导出、重启复用、密钥失效、备份恢复、换机与换证均走正确恢复流程 |
| A-INP01 | 五态机 | 至少 10,000 轮随机序列及双击边界，无残留键，队列饱和仍可释放，绝对定位误差 ≤1 源像素 |
| A-INP02 | Esc、Back、Focus | 鼠标侧键、横滚与合并位移正确，无重复 Back、卡键或自动重抓 |
| A-INP03 | 多设备 | USB、蓝牙、虚拟输入无双发，共同持键不早释，手柄 slot、mask、停震与拔出归零正确 |
| A-INP04 | HID | 系统过滤、拒绝授权、旧回调、异常描述符、复合设备与拔插可恢复，逐条演练八项防锁死措施 |
| A-INP05 | IME | 中英文、Emoji、ZWJ、死键、候选、删除和隐私模式无重发、乱码、敏感预览或日志 |
| A-AUD01 | Opus | 5/10/20 ms 样本数正确，连续缺包与帧长切换严格保序 PLC |
| A-AUD02 | 音频路由 | 耳机热插拔、来电、蓝牙切换无旧 PCM 重播，耳机转外放须确认，v1.0 不主动启用 SCO |
| A-AUD03 | A/V 同步 | 按两模式记录实际声画偏差、设备延迟、漂移、xRun 与排队峰值，验证时钟重置及缓冲限额 |
| A-VID01 | Codec | 真实能力匹配，三种编码 CSD 与恢复路径正确，不盲报 Main10、AV1 或 4:4:4 |
| A-VID02 | Surface | 连续旋转、销毁、折叠、重建及并发断流无崩溃和旧 Surface 访问，新 IDR 与首帧后才恢复输入 |
| A-VID03 | 高刷 | 记录实际显示 FPS、刷新率、P95/P99 时间及热降频，系统忽略帧率请求时显示真实结果 |
| A-VID04 | HDR | HDR/SDR 往返正常，10-bit SDR 不误启 HDR，退出还原色彩状态 |
| A-LIFE01 | FGS | API 31、33、34、35 启停合规，通知拒绝、启动受限、dataSync 超时与任务管理器停止均可回收 |
| A-LIFE02 | 进程死亡 | 强停且不调用 onDestroy，宿主独立过期租约、清输入、释放控制并恢复桌面 |
| A-FILE01 | SAF | 可 seek、不可 seek、未知长度、URI 撤销、管道取消及目录冲突按能力处理，无半成品误提交 |
| A-FILE02 | 大文件 | 内存有界、SHA-256 和字节数一致，断点与服务端一致，源变化拒绝恢复，两种协议状态隔离 |
| A-TERM01 | Mode A | 真实 QUIC 与备用 TLS 分别双向操作 ConPTY，验证宿主开流、帧序和背压，认证错误或 Open 结果未知不回退 |
| A-TERM02 | 终端撤销 | Opening 和 Live 期间锁屏、切用户、撤销均清除旧 shell，无迟到 Ready，配额可回收 |
| A-TERM03 | SSH | TOFU 重启持久，跨路由仍按逻辑目标核验，换钥拒绝，凭据受保护且无自动跨模式认证 |
| A-ABI01 | 原生库 | arm64 符号与依赖闭包正确，所有 ELF、APK 对齐合格，4 KB 与 16 KB 页真机可加载和串流 |
| A-BRAND01 | 产品白标专项（沿用原稿） | 签名前后包体、UI、图标、通知与日志的产品品牌面零命中，法定归属独立留证 |
| A-REL01 | 联合发布 | 白标和许可证两轨签核，GPLv3 对应源码可取得，SBOM、补丁、工具链和可复现构建归档齐全 |

### 9.5 真机 OEM 与交叉覆盖

以下为选机与分配要求，不代表已取得具体机型或实测通过。每行至少一台真机，允许增加机型补足交叉条件。所有设备先执行首配、SDR 串流、标准输入、耳机切换、断流与进程死亡，再执行专项。

| 必测设备族 | 重点形态与专项 |
|---|---|
| 三星 One UI | 手机或折叠屏，分屏、折叠与 Surface 重建，系统键和 HDR 切换 |
| 小米 HyperOS | 手机或平板，高刷、温控、后台限制、USB 接收器与通知 |
| OPPO ColorOS | 手机，Wi-Fi/蜂窝、VPN 共存、音频焦点和蓝牙热切换 |
| vivo OriginOS | 手机，预测性返回、CJK IME、任务清理、耳机防外放 |
| 接近原生 Android 的设备 | 权限和 API 行为基准，FGS 类型及超时、16 KB 页加载、Keystore 恢复 |
| 带实体键盘扩展坞的平板 | 磁吸键盘、USB-C Hub、复合 HID/DAC、蓝牙与触屏并用、外设拔插和多窗口 |

整组覆盖 Android 12–15（API 31/32、33、34、35）、Qualcomm 与 MediaTek 两类 SoC、手机和平板、4 KB 与 16 KB 页、60 Hz 和实测高刷。另配 Boot 键鼠、NKRO/多 Report ID 接收器、蓝牙手柄、模拟与 USB 耳机、A2DP 和可用的 LE Audio 设备。记录机型、ROM 构建、SoC、页大小、decoder、显示模式、音频路由、外设描述符摘要与网络类型。缺少关键组合时保留未测标记，禁止以其他 OEM 的成功结果推定通过。
