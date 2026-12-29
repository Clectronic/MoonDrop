# MoonDrop 3.0 应急终端接入说明

本 crate 为根工作区成员，统一由仓库根目录 `Cargo.toml` 与 `Cargo.lock` 管理依赖锁（历史独立 `Cargo.lock` 已移除）。使用 `cargo clippy --locked -p moondrop-terminal --all-targets -- -D warnings` 与 `cargo test --locked -p moondrop-terminal` 复现验证。

## 设备终端

1. 生产 v1 统一使用 `auth::ProductionTerminalTicketClaims` 和 `auth::{sign_terminal_ticket, verify_terminal_ticket}`。签名覆盖 `moondrop-terminal-v1`、零字节及原始 JSON。两段 Base64URL 均无填充。终端用途为 `terminal`，票据有效期为 [iat, exp)，最长 60 秒。旧协议仅编入历史回归测试。`ticket::Challenge` 只生成本地随机数，`ticket::Shell` 保留 Windows 调用接口。
2. 客户端固定服务端证书，使用已登记的客户端证书建立 TLS 1.3，禁用 0-RTT。QUIC 使用 `protocol::TERMINAL_ALPN`，宿主打开双向流，客户端调用 `accept_bi()`。双方各自维护一个 `protocol::Codec`。使用 `auth::EXPORTER_LABEL` 从本连接导出 32 字节。客户端对 `auth::PeerTerminalChallengeResponse` 调用 `into_open`，校验挑战时限与服务端绑定后生成 Open。
3. 宿主一次性消费同一连接的挑战，核对 nonce、TLS 绑定、Open 绑定和网格。`compute_tls_binding` 先传 exporter，`compute_open_binding` 先传 nonce。用票据中的来源设备匹配已登记的 mTLS 叶证书，按该身份从可信目录取公钥，调用 `verify_terminal_open_proof_with_trusted_key`。缺失登记或公钥不符时拒绝。黄金向量见 `tests/auth_wire.rs`。
4. 票据验签函数无状态。宿主负责原子消费 JTI、占用配额和检查撤销代、账户、目标 SID、允许的 shell 及桌面解锁状态。仅由交互用户代理启动 ConPTY，发送 Ready 前复核授权。Open 后断流先对账，禁止自动重开或转 SSH。
5. Ready 后通过 `Codec::split_ready` 分离读写。读取半帧时发生取消或传输失败应关闭连接并取消对端任务。使用有界写队列与 `ConPty::input_handle()` 施加背压。锁屏、注销或撤权立即取消会话，审计排除帧内容、命令、令牌及凭据。

## UI 与 SSH

- 聚焦终端前释放串流输入捕获。设备输出交给 VtTerminal::feed，按 take_dirty 刷新。Ctrl+C 使用 Key::CtrlC，复制使用独立快捷键。paste 拒绝未确认的多行输入和嵌入的控制序列。断开后先停止旧任务、清空输入，再调用 reset_and_zeroize。按设备、会话和 generation 丢弃迟到事件。
- Windows 保留 `Session::connect_with_options`、`race_tcp` 与按用户共享的 `HostKeys::open`。已保存配置仍通过原配置 ID 直接读取 DPAPI。新提供者按设备 ID 或 `host:<canonical_host>`、远端端口、用户名和明确选择的凭据类型读取。私钥路径只用于在本地读取受控字节。
- 跨平台调用 `Session::connect_with_provider`，注入 `StreamConnector`、按账户持久化的 `HostKeyStore` 和 `SshCredentialProvider`。连接器内部可以桥接，`SshTargetEndpoint` 始终使用逻辑主机和实际远端端口。设备按 ID 固定密钥，普通主机按规范化主机名固定。`HostKeys::default()` 仅供临时内存使用。
- 新接口遇到 `Unpinned` 时展示算法和 SHA-256 指纹。用户确认后用 `SshOptions::trust_tofu` 重连。遇到 `Mismatch` 时停止，独立核对后才可显式 `retrust`。Windows 原接口分别返回 `Untrusted` 和 `Changed`。通过主机密钥检查才读取凭据，通过用户认证才提交首次信任或替换记录。存储失败时禁止改用空库。
- SSH 可通过 `Session::recv_raw` 获取原始 stdout/stderr 字节流及 `Exit` / `Eof` / `Closed` 事件（同时同步更新内部 `VtTerminal`），下游代理应直接转发原始字节而非拼接 `take_dirty()` 屏幕快照，并持续消费至 `Closed` 再汇总退出码。只在用户主动勾选时调用 CredentialStore::save。私钥模式只存文件路径，口令另行征得同意。忘记设备时对两个 AuthMode 分别调用 forget。

## 验收边界

本地测试覆盖帧协议、生产票据和 Open 黄金向量、Windows 用户令牌、真实 ConPTY、SSH 回环和当前用户 DPAPI。真实双 SID、daemon 与 coord 的 QUIC 和 HTTP/1.1 全链路、跨进程 IPC 及串流焦点切换仍需在整合环境中验收。

