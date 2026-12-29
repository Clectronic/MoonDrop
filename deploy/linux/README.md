# MoonDrop 双站部署与运维

目标拓扑为国内主站 `cn.example.com` 和海外备站 `os.example.com`。两台主机各运行一套协调服务和组网中继节点。客户端按主、备顺序访问协调 API。备站每次同步结束后等待 30 秒再从主站拉取完整签名快照。传输内容走设备间链路，协调服务器保存账号、设备、密钥和票据相关数据。

> **先决定 TLS 入口。** 有域名时推荐 Caddy。只有公网 IP 时用协调服务内置 TLS，并在备站和 Windows 客户端固定证书指纹。以下两种入口任选一种。示例域名、地址、密码及密钥必须换成自己的。

| 到达位置 | 需要的入站端口 | 用途与限制 |
| --- | --- | --- |
| 两站 | TCP 29880 | 协调 API，包括主站的快照接口。公网始终使用 HTTPS |
| 两站 | TCP 和 UDP 11010 | MoonDrop 组网中继节点。示例下发 TCP，按需改为 `udp://` |
| 域名方案 | TCP 80、443 | Caddy 签发、续期和 HTTPS。Compose 另将宿主 29880 转到 Caddy 443 |
| 独立 DERP | TCP 80、443，UDP 3478 | 可选。与同一 IP 上的 Caddy 冲突 |
| Windows 设备 | TCP/UDP 29876，TCP/UDP 11010 | 默认传输、同账号控制、终端与内置组网。IPC 29877 与捕获管理口 47990 仅限本机回环，不做端口转发 |

同步两台主机的时钟。云安全组和宿主防火墙都要放行所选端口。Docker 发布端口可能绕过 UFW 的普通入站规则，需从外部验证。无需将捕获管理端口（TCP 47990）、本机 IPC（TCP 29877）、数据库或 Docker API 暴露到公网。串流本身在可信网络内放行 MoonDrop 捕获媒体端口（TCP 47984/47989/48010、UDP 47998-48000）。

## 1. 准备国内主站

以下按 Linux、Bash、Docker Engine 和 Compose v2 编写。命令在各自服务器的项目副本执行。保留完整仓库，Compose 从根目录构建。使用能管理 Docker 的受信管理员账号。无 Docker 时按第 5 节部署。

```bash
cd deploy/linux/cn-primary
umask 077
cp -n coord.toml.example coord.toml
# 仅在首次建站时执行。分别生成两个随机值，写入空占位符。
sed -i "s/^sync_secret = \"\"/sync_secret = \"$(openssl rand -hex 32)\"/;s/^jwt_secret = \"\"/jwt_secret = \"$(openssl rand -hex 32)\"/" coord.toml
vi coord.toml
```

- `role = "Primary"`，保持容器内 `listen_addr = "0.0.0.0:29880"`。修改 `public_base_url` 及两条 `[[mesh_relays]]` 的地址。中继名和 URL 要分别对应国内、海外，优先级保持 10、20。两站使用相同顺序。
- 将 `sync_secret` 和 `jwt_secret` 分别经受保护的渠道保存，备站复用相应值。前者保护含私钥的快照，后者签发访问令牌。两项不能互用。空 `jwt_secret` 会阻止启动。请将所有顶层字段放在第一条 `[[mesh_relays]]` 前。
- 镜像以 `moondrop` 用户运行，UID/GID 为 `10001:10001`。下面使用普通 rootful Docker，配置文件由 root 持有、容器组可读。rootless 或启用用户映射时需按实际映射调整，切勿设为全员可读。
- 准备已审核的组网中继镜像并标记为 `moondrop-relay:local`，或在 `.env` 中通过 `RELAY_IMAGE` 指定目标镜像地址。

### A. 域名和 Let's Encrypt

先将两站 DNS A 记录指向各自服务器。如发布 AAAA，确保 IPv6 也能到达相同服务。以下在本站目录执行，备站同样操作。

```bash
cp -n Caddyfile.example Caddyfile
vi Caddyfile                       # 将站点名替换为本站域名
sed -i -E 's/^(tls_(cert|key)_path = )/# \1/' coord.toml
printf '%s\n' 'COMPOSE_PROFILES=caddy' 'COORD_BIND=127.0.0.1:29881' > .env
sudo chown root:10001 coord.toml
sudo chmod 0640 coord.toml
docker compose --profile caddy config --quiet
docker compose --profile caddy up -d --build
docker compose logs --tail 50 caddy coord
curl -fsS https://cn.example.com:29880/api/v1/health
```

生产客户端填 `https://cn.example.com:29880` 和 `https://os.example.com:29880`。Caddy 通过容器网络访问 `http://coord:29880`，宿主机调试口为 `127.0.0.1:29881`。禁止把这个明文入口改为公网地址。公网证书自动续期，备站不填 `primary_cert_sha256`，客户端保持 `coord_cert_pins = []`。不要在启用 Caddy 的同时把后端映射到公网 29880。

### B. 裸 IP 和自签名 TLS

用实际 IP 替换域名，例如 `https://192.0.2.10:29880`。保留示例中的两个 TLS 路径。首次启动会在持久卷中生成密钥对。指定公网绑定前先确认两项都启用。

```bash
grep -E '^tls_(cert|key)_path = ' coord.toml   # 必须有两行
printf '%s\n' 'COORD_BIND=0.0.0.0:29880' > .env
sudo chown root:10001 coord.toml
sudo chmod 0640 coord.toml
docker compose config --quiet
docker compose up -d --build
docker compose logs --tail 30 coord
# 从已认证的主机终端取出公有证书，不导出私钥。
docker compose exec -T coord cat /var/lib/moondrop/coord.pem > site.pem
openssl x509 -in site.pem -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1
curl -fsS --cacert site.pem https://127.0.0.1:29880/api/v1/health
```

内置证书含回环地址。分别在两台服务器上读取叶证书 **DER 字节的 SHA-256**，得到两个 64 位十六进制字符串。通过已有可信的管理渠道核对指纹。禁止直接把公网首次握手返回的证书当作信任依据。

1. 海外 `coord.toml` 设置 `primary_url = "https://192.0.2.10:29880"`，取消 `primary_cert_sha256` 注释并填国内指纹。备站核对主站证书后才发送同步密钥。
2. Windows 安装时加 `-CoordCertPins @($cnPin, $osPin)`，或在 `daemon.toml` 顶层填 `coord_cert_pins = ["国内指纹", "海外指纹"]` 后重启服务。非空列表对**所有**协调 URL 生效。只填一个会导致另一个站点连接失败。
3. 换证时先在客户端同时加入旧、新指纹，再换服务器证书并同步修改备站的单个主站指纹。验证 `sync-now` 后移除旧指纹。恢复备份时同时恢复证书和私钥。切换到公有 CA 模式时要清空旧固定值。

## 2. 创建账号和邀请码

确认 `/api/v1/health` 返回 `status=ok`、`role=Primary` 后，在**国内主站**建账号。当前版本的管理权限来自服务器本地 CLI 和数据库文件权限。`user create` 创建的是普通登录账号，取名 `admin` 不会赋予额外 API 权限。

```bash
read -rsp '输入初始账号密码 ' MOONDROP_PASSWORD
echo
export MOONDROP_PASSWORD
docker compose exec -T -e MOONDROP_PASSWORD coord \
  moondrop-coord --config /etc/moondrop/coord.toml user create --username admin
unset MOONDROP_PASSWORD
docker compose exec -T coord moondrop-coord --config /etc/moondrop/coord.toml \
  invite create --max-uses 1 --expires-in-secs 3600
```

妥善交付终端输出的一次性邀请码。也可以只创建账号，让两台 Windows 设备直接登录同一个账号。邀请码用于注册新账号，同一账号的第二台设备无需再次注册。口令不要作为 `--password` 明文放入 shell 历史。

## 3. 部署海外备站并确认复制

在海外服务器的项目根目录执行以下准备工作。

```bash
cd deploy/linux/overseas-backup
umask 077
cp -n coord.toml.example coord.toml
vi coord.toml
```

确认 `role = "Standby"`、`sync_interval_secs = 30`、`primary_url` 指向国内 HTTPS 基础地址，不带 `/api/v1`。复制主站对应的两个密钥，修改本机 `public_base_url` 和两条中继地址。裸 IP 还要填国内主站指纹。**不要复制主站 TLS 私钥到备站。**

按第 1 节 A 或 B 在海外目录进行相同的入口配置，使用海外域名或 IP。健康检查应返回 `Standby`。首次验收可按下列步骤暂停后台复制再手动导入，避免两个进程同时应用快照。此时不要将客户端切到备站。

```bash
docker compose stop coord
docker compose run --rm --no-deps coord sync-now
# 预期打印 Snapshot applied；如果失败，先修正错误并重试。
docker compose up -d coord relay
docker compose ps
docker compose logs --since 2m coord relay
```

`serve` 启动后会立即拉取，之后按间隔重复。`health` 只证明 API 正常。再使用主站已创建的测试账号验证备站登录，或只读比较两个库的账号及设备数量。可在主站新建一个短期测试邀请码，等待一次成功同步，再核对备站记录数。不要在备站上消耗邀请码或进行永久管理写入。

### 易混淆的切换语义

- 快照在一个事务中替换 `meta`、`users`、`invites`、`devices`，包含签名种子、设备令牌哈希及组网密钥。刷新令牌按站点保存。客户端在连接失败或服务器 5xx 时可尝试备用 URL。明确的 401/403 不会被绕开。刚注册就切站可能因快照落后需要重新登录。
- 备站具有写接口。恢复同步会覆盖备站独立变更。短暂故障期间暂停注册、解绑、换证等操作。长期接管前先隔离旧主站，停备站并备份，将备站改为 `Primary`，删除上游 URL 和指纹，重启并更新客户端顺序。恢复原主机时先作为 `Standby` 从现主站拉取，核对后再择时切回。任何时候只维护一个写入主站。
- 两台组网中继节点独立运行。客户端把 `priority` 较小的地址优先下发到内置组网引擎。实际流量路径由组网引擎按延迟动态决定。默认通配符 `moondrop-*` 只按名称匹配，不能验证用户归属。部署后可用主站数据库的 `SELECT mesh_network_name FROM users;` 获取具体名称，在两站 `.env` 中将 `RELAY_NETWORKS` 收紧到允许的名称或用防火墙限制来源。新增账号时同步更新。不要公开组网密钥。

## 4. 日常验证、升级和恢复

在目标站点的 Compose 目录执行。若需变更绑定挂载的文件，使用 `sudoedit coord.toml`，重新确认权限，再重建容器。编辑器可能替换文件的 inode，简单重启不一定能读到新版内容。

```bash
docker compose ps
docker compose logs --tail 100 coord relay
# 域名模式
curl -fsS https://cn.example.com:29880/api/v1/health
curl -fsS https://os.example.com:29880/api/v1/health
# 查找实际的持久卷路径，供 rootful Docker 宿主机的 sqlite3 只读验证
dbdir=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/moondrop"}}{{.Source}}{{end}}{{end}}' "$(docker compose ps -q coord)")
test -n "$dbdir" && sudo sqlite3 -readonly "$dbdir/coord.db" \
  'SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM invites), (SELECT count(*) FROM devices);'
```

- **备份**。SQLite 启用 WAL。使用 `sqlite3` 的 `.backup` 一致性备份，或停服后备份整个数据卷。示例先用 `sudo install -d -m 0700 /var/backups/moondrop` 建私有目录，再执行 `sudo sqlite3 "$dbdir/coord.db" ".backup '/var/backups/moondrop/coord-$(date +%Y%m%d-%H%M%S).db'"`。另存两站的配置、内置 TLS 密钥对或 Caddy 数据卷。加密离机保存，定期在隔离环境恢复并检查 `PRAGMA integrity_check;`。备站会同步误删除，仍需历史备份。
- **升级**。先升级备站，检查同步和设备心跳，再升级主站。执行 `docker compose up -d --build --force-recreate`。保留上个镜像及配套备份。禁止用 `docker compose down -v` 作为常规更新命令。
- **故障演练**。在维护窗口中确认最近快照有效，暂时停止主站 `coord`，在 Windows 查看当前协调 URL，并在两个已登记设备间传一个小文件。恢复主站，核对备站日志。再单独停国内 `relay` 验证海外节点。若 IPv6 或局域网仍然直通，传输成功本身不能证明中继可用，应在客户端状态页核对内置组网对等链路与中继流量。

## 5. 不使用 Docker 的 systemd 方案

每台 Linux 主机从项目根目录编译，或安装对应架构的 Linux CI 产物。以下以 Debian/Ubuntu 为例。准备 Rust 工具链、C 编译器、`pkg-config` 及已核验 SHA-256 的中继二进制 `moondrop-relay`。由于仓库根工作区包含仅用于 Windows 构建的本地路径依赖，Linux 原生编译与 `Dockerfile.coord` 一致，需先在临时构建目录裁剪工作区成员为 `moondrop-core` 与 `moondrop-coord`：

```bash
BUILD_DIR=$(mktemp -d)
trap 'rm -rf "$BUILD_DIR"' EXIT
cp Cargo.toml Cargo.lock "$BUILD_DIR/"
mkdir -p "$BUILD_DIR/crates"
cp -a crates/moondrop-core crates/moondrop-coord "$BUILD_DIR/crates/"
awk '
  { sub(/\r$/, "") }
  /^members[[:space:]]*=[[:space:]]*\[/ {
    print "members = [\"crates/moondrop-core\", \"crates/moondrop-coord\"]"
    in_members = ($0 !~ /\]/)
    next
  }
  in_members { if ($0 ~ /\]/) in_members = 0; next }
  /^moondrop-(mesh|player|terminal|daemon|ui|installer)[[:space:]]*=/ { next }
  { print }
' "$BUILD_DIR/Cargo.toml" > "$BUILD_DIR/Cargo.toml.linux"
mv "$BUILD_DIR/Cargo.toml.linux" "$BUILD_DIR/Cargo.toml"
(cd "$BUILD_DIR" && cargo build --release -p moondrop-coord)
sudo install -m 0755 "$BUILD_DIR/target/release/moondrop-coord" ./moondrop-relay /usr/local/bin/
id moondrop >/dev/null 2>&1 || sudo useradd --system --user-group \
  --home-dir /var/lib/moondrop --shell /usr/sbin/nologin moondrop
sudo install -d -o root -g moondrop -m 0750 /etc/moondrop
sudo install -d -o moondrop -g moondrop -m 0700 /var/lib/moondrop
cd deploy/linux/cn-primary         # 海外改为 deploy/linux/overseas-backup
umask 077
cp -n coord.toml.example coord.toml
vi coord.toml                      # 按第 1、3 节填写 URLs、两项密钥和 TLS
sudo install -o root -g moondrop -m 0640 coord.toml /etc/moondrop/coord.toml
sudo install -m 0644 moondrop-coord.service moondrop-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now moondrop-coord moondrop-relay
sudo systemctl status moondrop-coord moondrop-relay --no-pager
sudo journalctl -u moondrop-coord -u moondrop-relay -n 50 --no-pager
```

- 裸 IP 保留内置 TLS。用 `sudo openssl x509 -in /var/lib/moondrop/coord.pem -outform DER | openssl dgst -sha256` 在每台取得指纹。备站首次同步前配置主站指纹。
- 域名模式将协调服务改为 `listen_addr = "127.0.0.1:29881"`，同时注释两个 TLS 路径。安装 Caddy，在 `/etc/caddy/Caddyfile` 中把示例的站点地址改成 `cn.example.com, cn.example.com:29880` 或对应的海外域名，将上游改为 `http://127.0.0.1:29881`。执行 `sudo caddy validate --config /etc/caddy/Caddyfile` 及 `sudo systemctl reload caddy`。云防火墙端口与第 1 节 A 相同。
- 仅在主站运行以下管理命令。CLI 应使用服务用户和同一份绝对路径配置，防止另建数据库或产生 root 所有的 WAL 文件。

```bash
sudo -u moondrop moondrop-coord --config /etc/moondrop/coord.toml \
  invite create --max-uses 1 --expires-in-secs 3600
read -rsp '输入初始账号密码 ' MOONDROP_PASSWORD
echo
export MOONDROP_PASSWORD
sudo --preserve-env=MOONDROP_PASSWORD -u moondrop moondrop-coord \
  --config /etc/moondrop/coord.toml user create --username admin
unset MOONDROP_PASSWORD
```

仅在海外备站的维护窗口手动导入快照。

```bash
sudo systemctl stop moondrop-coord
sudo -u moondrop moondrop-coord --config /etc/moondrop/coord.toml sync-now
# 确认 Snapshot applied
sudo systemctl start moondrop-coord
sudo journalctl -u moondrop-coord -n 30 --no-pager
```

## 6. 可选的 Tailscale 双 DERP

此方案供已有 tailnet 的用户提供就近中继。Tailscale 根据延迟和可用性自行选区，900 和 901 是区域标识，无法强制国内优先。MoonDrop 当前自动下发内置组网配置，未自动发现 tailnet 地址。可将 Tailscale 地址作为独立运维或 SSH 通道。DERP 不承担 MoonDrop 账号、票据和快照服务。

1. 为两个 DERP 各准备独立的公网 IP 和 DNS 名称，例如 `derp-cn.example.com`、`derp-os.example.com`。开放 TCP 80/443、UDP 3478。若协调服务使用内置 TLS 29880，可同机部署。Caddy 已占用 80/443 时请将 DERP 部署到独立主机或另配独立 IP 和明确的端口绑定。不要经过普通 HTTP 反向代理。
2. 在每个 DERP 宿主安装并登录对应 tailnet 的 `tailscaled`，确认 `tailscale status` 可见要接入的客户端，`/var/run/tailscale/tailscaled.sock` 存在。模板启用 `-verify-clients`，构建参数应与本机 daemon 的源码版本一致。挂载 Unix socket 意味着容器可调用本机 Tailscale API，只运行可信构建。参见 [Tailscale 官方 derper 运行说明](https://github.com/tailscale/tailscale/blob/main/cmd/derper/README.md)。
3. 在两站各自的项目副本执行，海外替换域名。以下假设使用官方稳定发行版，定制构建需手动指定对应源码版本。

```bash
cd deploy/linux/tailscale-derp
test -S /var/run/tailscale/tailscaled.sock
tailscaled --version
printf 'DERP_HOST=derp-cn.example.com\nTS_VERSION=v%s\n' "$(tailscaled --version | head -n1 | awk '{print $1}')" > .env
docker compose -f docker-compose.derp.yml config --quiet
docker compose -f docker-compose.derp.yml up -d --build
docker compose -f docker-compose.derp.yml logs --tail 60 derper
```

4. 将 [derp-cn-overseas.json](tailscale-derp/derp-cn-overseas.json) 的域名替换为实际值。可为各节点增加固定的 `IPv4` 和 `IPv6` 字段。把 `derpMap` 合入 tailnet 的现有访问策略，保留原有 grants、ACL、测试及其他区域，避免区域编号冲突。模板保留官方默认区域。先验证，再考虑是否关闭默认区域。
5. 在客户端运行 `tailscale netcheck`、`tailscale debug derp-map`、`tailscale ping <对端名称>`。检查两个区域的延迟以及直连或中继结果。若提示无权限，检查两端可见性、本机 socket 和版本。升级 tailscaled 时同步重新构建 derper。

## 7. 排错速查

| 现象 | 检查方法 |
| --- | --- |
| 容器启动报权限或数据库只读 | 核对 `coord.toml` 的组权限、UID 10001 及 `/var/lib/moondrop` 卷写权限。SELinux 主机为配置文件设置合适的容器读取标签 |
| Caddy 502 或证书签发失败 | 检查 DNS 和 80/443，从主机 `curl -fsS http://127.0.0.1:29881/api/v1/health`。若内部仍是 TLS，核对两项路径是否都已注释并重建容器 |
| 备站 `standby sync failed` | 核对主站 URL 不带 API 后缀、HTTPS 证书及指纹、两站 `sync_secret`。401 优先查密钥。用 `sync-now` 复现，避免将同步密钥写入日志 |
| 主站可达但无设备 | 检查同账号登录、设备心跳、快照代次和时钟。不要把 refresh token 当作跨站通用凭据 |
| 中继不可用 | 检查 `11010/tcp`、`11010/udp` 两层防火墙、网络名白名单、内置组网状态与中继日志。检查 10.126.x.0/24 是否与本地网段冲突 |
| Windows 启动后找不到服务或无法投放 | 按[项目首页](../../README.md)检查服务、目录 ACL、MoonDrop 防火墙规则组、IPC 发现文件和登录状态。避免把令牌、完整状态 JSON、配置或快照贴到工单 |
