# EdgeNode 安装、模块配置与升级

每台边缘节点由低权限 `edge-node` 控制器管理，向 EdgeAPI 主动建立双向 mTLS gRPC 控制流（默认 `7443` 端口），并按需启用 `access`（主机 IP + 内核 WireGuard，无 BGP）、`router`（BIRD 2 + 内核 WireGuard）、`proxy`（sing-box + 正向代理）、`cdn`（Rust/Pingora + WAF）与 `security`（eBPF/XDP + nftables）工作模块。

- **Linux 宿主机安装**：使用统一安装脚本 `install-node.sh`，支持 Debian/Ubuntu/RHEL（systemd）与 Alpine Linux（OpenRC），基础安装无需 Python 或 OpenSSL CLI。启用签名自动更新时需要支持 Ed25519 和 `pkeyutl -rawin` 的 OpenSSL 3。
- **Docker 容器安装**：适用于无需 BGP/WireGuard 与宿主机 XDP 的纯 `cdn` / `proxy` 节点，见 [Docker EdgeNode 手册](docker/edge-node/README.md)。

## 宿主机一键安装

### 方式 A：通过管理站向导安装（推荐）

在管理台「边缘节点」签发单机一次性令牌或受限批量发现令牌。向导的命令只引用文件路径，控制端地址和集群设备 CA 由管理站脚本提供。

1. 在节点用 root 创建 `/root/edge-enroll`，目录权限 `0700`。单独下载令牌，通过受保护的文件传输通道放到 `/root/edge-enroll/enrollment.token`，属主 root，权限 `0600`。不要把文件内容粘进终端、聊天、剪贴板管理器或录屏。下载、窗口失焦、切页、到期或十分钟后，页面会清除可下载的值。丢失时须重新签发，批量令牌应先撤销旧值。
2. 勾选需要运行的模块，在目标节点执行向导命令。基础脚本也可在未提供文件时提示隐藏输入。下例安装 CDN，使用本机回环端口。要对外服务，传入 `--cdn-listen` 和本机实际拥有的单播 IP 与端口。
3. 核对机器 ID、探针和发布回执，删除下载目录、传输中转目录及节点上的令牌副本，撤销未用完的批量令牌。

```bash
tmp=$(mktemp) && \
  curl -q -fsSL --proto =https --proto-redir =https https://console.example.net/api/v1/public/node-installer -o "$tmp" && \
  sudo sh "$tmp" --modules cdn && \
  rm -f "$tmp"
```

### 方式 B：离线包或自定义参数安装

使用发布包或内置脚本 `install-node.sh` 时，可将设备 CA 公钥（`/api/v1/public/control-ca.pem`）与一次性令牌文件（权限 `0600`，勿将令牌放在命令行参数中）放入 `/root/edge-enroll/`，或显式传入参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--endpoints HOST:7443[,...]` | 内嵌控制地址 | 必填，1–32 个控制端 `host:port`，支持逗号分隔故障切换 |
| `--ca FILE` | 内嵌 CA 或 `/root/edge-enroll/machine-ca.pem` | 集群设备 CA 公钥路径 |
| `--modules LIST` | 空（仅控制器） | 逗号分隔，如 `access,cdn` 或 `router,proxy,cdn`。`router` 与 `access` 互斥 |
| `--router-id IPv4` | — | 仅 `router` 使用，指定初始化 BIRD 的唯一 Router ID |
| `--public-egress` | 关闭 | 允许 `edge-proxy` 对校验通过的公网目标出站 |
| `--cdn-listen IP:PORT` | `0.0.0.0:443` | `edge-cdn` 监听地址与端口 |
| `--allow-origin IP:PORT` | 可选（不限制公网源站） | 可重复指定；设置后仅允许白名单源站，未设置时仍强制拦截私网/回环与保留地址 |
| `--http3` | 关闭 | 为 `edge-cdn` 启用 HTTP/3（需放行同端口 UDP） |
| `--archive FILE` | 自动下载同版本归档 | 指定本地 `edge-node-{linux,alpine}-<arch>.tar.gz` 离线安装 |
| `--token-file FILE` | 终端隐藏输入或 `/root/edge-enroll/enrollment.token` | 一次性或批量发现令牌文件路径（注册后请删除） |
| `--auto-update-url` / `--auto-update-key` | 关闭 | 启用签名自动更新通道与 Ed25519 公钥（可选 `--auto-update-channel`、`--auto-update-min-serial`） |

`install-node.sh` 会校验目标归档的 SHA-256 摘要，随后调用纯 Go 命令 `edge-node install` 完成解包、低权限账号创建、注册（`enroll`）、环境文件生成、服务单元注册与启动自检。

## Alpine Linux 与 OpenRC

Alpine 节点需使用**持久化磁盘安装**（不支持仅内存的 diskless 模式），确保 `/opt/edge-node`、`/etc/edge-node` 与 `/var/lib/edge-node` 跨重启保留。

- **零 Python 依赖**：`install-node.sh` 在 Alpine 上仅安装必要的 POSIX/系统包（如 `bash`、`ca-certificates`、`coreutils`、`curl`、`flock`、`runuser`、`setpriv`、`shadow`、`tar`、`util-linux-misc`，按模块追加 `iproute2-ss`、`libgcc`、`bird2`、`wireguard-tools-wg`），无需安装 `python3`。选择自动更新时额外安装 `openssl`。
- **挂载命名空间隔离**：OpenRC 服务模板通过 `/usr/bin/unshare -m -i --propagation private`（由 `util-linux-misc` 提供）拉起 `edge-node launch <unit>`，在纯 Go 中挂载私有 `/tmp` 与只读 `/var/lib/edge-node` 视图，仅将当前工作进程自己的状态目录绑定回可写路径，并通过 `FD_CLOEXEC` 防止文件描述符泄漏。

| 操作 | systemd (Debian / Ubuntu / RHEL) | OpenRC (Alpine Linux) |
| --- | --- | --- |
| 启动 / 重启控制器 | `systemctl restart edge-node.service` | `rc-service edge-node restart` |
| 查看状态 | `systemctl status edge-node edge-cdn` | `rc-service edge-node status` |
| 查看日志 | `journalctl -u edge-node -u edge-cdn -n 100` | 查看 `/var/log/messages`（syslog） |

## 模块配置与 `/etc/edge-node/*.env`

安装器根据 `--modules` 写入 `/etc/edge-node/node.env` 及各模块环境文件（已存在时保留宿主机配置，不会覆盖）：

| 模块 | 环境文件 | 核心参数与行为 |
| --- | --- | --- |
| `access` | `node.env` | 控制器使用 `--access-state`，服务名为 `edge-router`。工作进程固定使用 `--host-only`，不使用 BIRD 和 `router.env` |
| `router` | `node.env` 和可选的 `router.env` | 安装器使用 Router ID 初始化 BIRD，运行中按签发计划管理 BGP、RPKI、BFD、ECMP、内核 WireGuard 和业务 IP |
| `proxy` | `proxy.env` | 默认仅允许回环测试源站（`127.0.0.1:18082`）；加 `--public-egress` 后允许校验通过的全球单播公网目标并禁止混合私网 DNS 解析 |
| `cdn` | `cdn.env` | 默认 `EDGE_CDN_ARGS=--machine <MACHINE_HEX> --listen 0.0.0.0:443`；`--allow-origin` 为可选白名单，未设置时允许所有公网源站但始终拒绝私网、回环与保留地址 |

### 主机网络接入

仅需托管 IP 和点对点业务隧道时，选择 `--modules access`，可与 CDN 或代理组合。不要提供 `--router-id`。确认 Linux 内核支持所需的 WireGuard 和 dummy 设备。托管现有网卡上的新增地址需要内核支持 `IFA_PROTO` 标记。设备私钥保存在 `/var/lib/edge-node/router/wg-access.key`，无需上传。安装完成后在机器网络页单独提交并审批计划，再分别检查两端就绪状态。详见[业务接入与发布顺序](../docs/spec/fabric.md)。

### CDN 专项说明

初装时，安装器在注册前尝试绑定配置的 TCP 地址，启用 `--http3` 时同时检查同端口 UDP。预检失败会保留接入令牌。预检结束即释放端口，请用实际启动结果确认就绪。默认地址仅供本机访问。对外服务时在节点和控制台填写同一可绑定的具体地址，避开已配置的代理端口。

- **HTTP/3 监听与回源**：追加 `--http3` 后重启 `edge-cdn` 即可开启访客侧 QUIC/HTTP3（需在防火墙放行同端口 TCP 与 UDP）。站点回源协议在控制台独立选择 `http` / `https` / `h3`。
- **两级缓存与磁盘目录**：内存与磁盘缓存上限在管理站「CDN 机器发布」中配置（未设置时默认 32 MiB 内存、无磁盘缓存；单机上限受 `--memory-cache-bytes` ≤ 4 GiB 与 `--disk-cache-bytes` ≤ 16 GiB 约束）。默认磁盘路径为 `/var/lib/edge-node/cdn/cache`。在 Alpine 上如需外挂独立磁盘，请挂载到隔离目录之外（如 `/var/cache/edge-cdn/objects`，属主 `edge-node`，权限 `0700`）并通过 `--cache-dir` 指定；systemd 主机需同步在 drop-in 中添加 `ReadWritePaths=`。
- **GeoIP 与 WAF 限制**：需要国家/地区或 ASN 规则时，在 `EDGE_CDN_ARGS` 追加 `--geo-mmdb /usr/share/GeoIP/GeoLite2-City.mmdb` 或 `--asn-mmdb /usr/share/GeoIP/GeoLite2-ASN.mmdb` 并重启 `edge-cdn`。启用 CRS 的站点会跳过媒体缓存，请求体检查预算为 64 KiB，严格响应检查正文上限为 512 KiB。

### 代理与托管出口池

首次为节点分配正向代理时，EdgeAPI 会在同一事务中初始化回环 HTTP（默认 `18080`）与 SOCKS5（默认 `18081`，含绑定的 UDP 转发）端口。使用托管公网出口池前，需先在节点 `/var/lib/edge-node/proxy/proxy.json`（属主 `edge-node`，权限 `0600`）登记本机实际拥有的允许源地址并重启 `edge-proxy`，再到控制台配置同一对地址：

```json
{"version":1,"allowed_sources":["192.0.2.12","2001:db8::12"]}
```

### 工作进程状态隔离

每个工作进程（`edge-router`、`edge-proxy`、`edge-cdn`）均以只读方式挂载 `/var/lib/edge-node` 的临时视图，仅能读写自身子目录（`router` 另可写入 BIRD 配置目录），`proxy` 与 `cdn` 无法访问 BIRD 运行时或控制器状态。多租户互不信任负载仍应部署在独立主机上。

## `edge-node` CLI 子命令速查

| 命令 | 用途 |
| --- | --- |
| `edge-node install` | 纯 Go 宿主机安装器（由 `install-node.sh` 调用，完成解包、账号、注册与服务注册） |
| `edge-node launch <unit>` | OpenRC 命名空间启动器，挂载隔离目录并以 `FD_CLOEXEC` 拉起工作进程 |
| `edge-node enroll` | 手动向控制端注册节点凭据并保存至 `--state`（默认 `/var/lib/edge-node`） |
| `edge-node run` | 控制器主循环，维持 mTLS gRPC 控制流、遥测采样与本地模块调度 |
| `edge-node renew` | 手动触发或检查设备 mTLS 证书续签 |
| `edge-node trust --ca <PEM>` | 在不中断身份的前提下原子更新并校验重叠设备 CA bundle |
| `edge-node machine-id` | 从 `state.json` 读取当前机器 32 位十六进制 ID（供容器/脚本自动注入） |
| `edge-node security` | 主机安全策略校验、应用与本地状态管理 |

## 升级、回退与设备 CA 轮换

### 节点升级

```bash
EDGE_RELEASE_SHA256=替换为可信摘要 \
  /opt/edge-node/current/upgrade.sh node /var/tmp/edge-node-linux-amd64.tar.gz NEW_VERSION
```

- **仅升级控制器热修复**：使用新包的 `upgrade.sh --controller-only node ...`。若检测到活跃工作进程或服务单元需要变更，脚本会安全中止并提示执行全量升级。
- **保持 BIRD 运行**：常规控制器或完整节点升级均尽量保持既有 BIRD 进程不断流；更新服务单元后的新挂载限制将在 BIRD 下次计划重启时生效。若重启或健康检查失败，脚本会自动回退符号链接与单元文件。
- **手动更新**应核对发布来源，检查同版 `SHA256SUMS` 中本系统与架构的唯一记录，并传入 `EDGE_RELEASE_SHA256`。向导在私有临时目录内完成上述步骤。代理和 CDN 就绪要求 `worker.sock` 和 `ingest.sock` 均在监听。
- **签名自动更新**默认关闭。首次安装时同时提供 `--auto-update-url` 和可信的 `--auto-update-key`，使用独立 Ed25519 公钥，检查签名、序号与期限。systemd 下检查 `systemctl status edge-update@node.timer`。Alpine 安装器写入 `/etc/periodic/daily/edge-node-update`，需确认 `crond` 在运行并调度 daily。检查更新日志，升级回退后使用更高序号重试。详见[签名自动升级](updates.md)。

### 设备 CA 轮换

在 EdgeAPI 提交新设备 CA 前，需在每台节点安装同时包含旧 CA 与新 CA 的公共 bundle：

```bash
systemctl stop edge-node.service
runuser -u edge-node -- /opt/edge-node/current/edge-node trust \
  --ca /etc/edge-node/machine-ca.pem --state /var/lib/edge-node
systemctl start edge-node.service
```

`trust` 会拒绝无法验证当前节点证书的 bundle。待 EdgeAPI 提交新 CA 并确认所有节点完成证书续签后，再在控制端执行 `keys retire` 退役旧 CA。

## 可选宿主机安全防护

发布包内置 `security.example.json` 与预编译 `edge_filter.bpf.o`（eBPF/XDP + nftables）。启用前务必先固定策略公钥、配置救援网段并核对独占监听端口，详见[安全中心部署与恢复](security.md)。
