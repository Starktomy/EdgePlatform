# Edge CDN 运行手册

`edge-cdn` 用 Rust 和 Pingora 0.9.1 直接接收 HTTPS 请求。纯 CDN 节点运行两个进程。Go `edge-node` 持有机器凭据，通过 mTLS 双向 gRPC 接收指令、拉取清单、持久化并转交回执。Rust 进程通过 `worker.sock` 提供本机控制接口，在内存中选择证书、匹配站点、查缓存和回源。没有 OpenResty、Lua、远程 CDN 管理端口或额外的网络隧道。

## 一条命令验收

在仓库根运行。构建需要 Linux、Rust 和 Cargo 1.94.1 或更新版本、C 编译环境、Perl、Make、CMake、pkg-config、OpenSSL 和 protoc。缺少 protoc 时可使用仓库的 Python 依赖。检查另需 rustfmt、Clippy。集成验收还需 Linux 网络命名空间权限、iproute2、unshare、nsenter、Go 1.27.5、Python 3.12+、Node.js 22.12+、支持 HTTP/2 的 curl、aioquic、MariaDB 客户端和隔离的 MariaDB 测试实例。

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r tools/requirements.txt aioquic
npm --prefix apps/portal ci
npm --prefix apps/console ci
export TEST_DB_SOCKET=/path/to/test-mariadb.sock
make cdn-check
make cdn-smoke
~~~

- `make cdn` 单独构建开发程序，默认输出 `apps/cdn/target/debug/edge-cdn`。设置了 `CARGO_TARGET_DIR` 时使用该目录。优化构建可运行 `cargo build --locked --release --manifest-path apps/cdn/Cargo.toml`。
- `make cdn-check` 运行格式、Clippy 和 Rust 单测。Rust 类型从仓库的共享 proto 生成。修改契约后同时运行 `make proto` 更新 Go 代码。
- `make cdn-smoke` 建立临时库、两个完整的 EdgeAPI 副本、真实注册节点和独立网络命名空间中的测试源站。两个命名空间通过 veth 相连，均无默认路由。自动验证同端口两套 TLS 证书、HTTP/1.1、HTTP/2、HTTP/3、跨协议缓存和限流、跨站拒绝、节点额度变更、HTTP、HTTPS 和独立 QUIC 源站、错误证书、断点续传、分片拼接、并发合并、缓存统计、私钥权限、候选拒绝、重启恢复、控制副本切换、缓存换代、空清单下线，以及离线到期后重启仍拒绝访问。结束时清理本次临时资源。测试账户须能创建和删除测试库。

## 手动启动

先按[本地接入步骤](../../docs/development.md)运行 `make dev` 并完成节点注册。保留开发栈和注册状态目录，同一目录只运行一个 EdgeNode。准备一台独立且受你控制的公网测试源站，配置好 Host 和 HTTP 端口。只需本机验收时直接运行 `make cdn-smoke`。以下命令在仓库根、同一 Bash 终端执行，使用和开发栈相同的测试数据库 socket 与用户。将下方示例值替换为本次实际值。设置 `DEV_DIR`、`EDGE_DEV_DB` 为日志中 `Local test files` 与 `Development database` 的值。`MACHINE` 使用注册输出的 32 位十六进制编号，`STATE` 指向已经注册的节点状态目录。

~~~bash
export EDGE_DEV_DIR="$DEV_DIR"
export EDGE_DEV_DB=edge_dev_0123456789abcdef
export TEST_DB_SOCKET=/path/to/test-mariadb.sock
MACHINE=0123456789abcdef0123456789abcdef
STATE=/path/to/enrolled-node
make cdn
CDN_STATE="$(mktemp -d)"
mkdir -m 700 "$CDN_STATE/certs"
ORIGIN="REPLACE_WITH_YOUR_PUBLIC_IPV4:18092"
ORIGIN_HOST=origin.example.com
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=site.test \
  -addext subjectAltName=DNS:site.test \
  -out "$CDN_STATE/leaf.crt" -keyout "$CDN_STATE/leaf.key"
FP="$(openssl x509 -in "$CDN_STATE/leaf.crt" -outform DER | sha256sum | cut -d' ' -f1)"
chmod 600 "$CDN_STATE/leaf.crt" "$CDN_STATE/leaf.key"
mv "$CDN_STATE/leaf.crt" "$CDN_STATE/certs/$FP.crt"
mv "$CDN_STATE/leaf.key" "$CDN_STATE/certs/$FP.key"
"${CARGO_TARGET_DIR:-apps/cdn/target}/debug/edge-cdn" --state "$CDN_STATE" \
  --machine "$MACHINE" --listen 127.0.0.1:18443 --allow-origin "$ORIGIN" \
  --http3 --cache-dir "$CDN_STATE/cache" --disk-cache-bytes 268435456 &
CDN_PID=$!
"$DEV_DIR/edge-node" run --state "$STATE" --cdn-state "$CDN_STATE" &
NODE_PID=$!
~~~

开发版要求两个进程以同一个本地用户运行并互验 Unix 对端 UID。私有目录为 0700，socket、清单和密钥为 0600。证书链使用 PEM，叶子排第一，文件名取叶子 DER 的 SHA-256 小写十六进制值。示例预置 PEM 私钥并只发布指纹。托管证书走另一条路径，控制服务按机器身份加密封装证书链和私钥，EdgeNode 校验指纹、私钥、SAN、时间及链签名后写入私有证书目录。这里用的自签证书仅供回环测试。

**仅支持固定公网源站。** API 在创建、更新、发布和制品分发时校验，EdgeNode 和 Rust 进程分别复核。禁止回环、私网、共享地址、链路本地、云平台保留地址、文档网段、IPv4 映射 IPv6 等特殊地址。完整规则见[共享排除表](../../contracts/netpolicy/excluded.cidr)，IPv6 仅接受 `2000::/3` 内的非排除地址。工作进程在启动和加载快照时还会排除本机接口地址，接口地址变化后应重新加载配置。运营方应通过出口防火墙限制可访问目标，禁止将管理服务、节点公网地址及转发到内网的网关加入列表。不同租户如果需要不同授权范围，请使用独立的节点池。

可以重复传入 `--allow-origin IP:PORT`。监听和回源地址均须明确指定，变更清单无法扩大该列表。加 `--access-log` 可在 stderr 打印站点编号、响应码、发送字节和缓存命中标记，默认关闭。代理共机时另外传入 `edge-node run` 的 `--proxy-state`，各模块使用独立目录和独立发布队列。

## 按集群部署站点

1. 升级控制面并完成数据库迁移，再升级 EdgeNode 和 CDN 工作进程。启用多地址前核对机器已上报 `cdn_multi_listener`。原有手工部署和默认机器池保持原状。
2. 在「集群管理」创建专用资源池，选择机器、填写监听地址并保存成员。首批成员确定集群所属组织。机器可加入多个同组织集群。优先级 1 表示主用，较大的数字表示备用。需要补位时优先补足缺少的故障域，同优先级优先选择权重较大的成员。
3. 在站点「集群部署」选择集群、证书、最低就绪副本和独立故障域数。预览会列出目标机器、来源和跳过原因。同一机器只部署一份，滚动发布期间每站最多 16 份副本。已有手工指定的机器默认保留，只有显式勾选「接管」才会移除手工来源。
4. 确认发布后逐机核对回执和健康探测。新增或重试副本使用确认时的站点版本，机器上的其他站点沿用有效快照。失败后查看机器部署记录，修复证书、监听或资源问题，再预览并确认。自动补位仅覆盖已确认的候选机器、监听和来源。修改成员后需重新确认站点部署。
5. 退出集群时仍有其他来源的副本继续服务。最后一个来源移除后，先确认替代副本健康，再核实外部入口和存量连接已排空，点击「确认排空并下线」。托管 DNS 还需等待供应商同步和 TTL 到期。确认前可重新加入成员并重新预览发布来取消排空。

多地址使用一组明确的同端口监听，例如 `--listen '192.0.2.10:443,[2001:db8::10]:443'`。请将文档地址替换为机器已有的地址。每台机器最多 8 个监听，所有集群和站点都必须授权整组地址，组内共享站点、证书和缓存。若不同站点需要隔离入口，请选择不同机器。启用 HTTP/3 时，每个地址都需同时开放 TCP 和 UDP。共用 Anycast 地址还需核对受管路由和各宣告点的站点健康证据。

## 按机器配置两级缓存

在 EdgeConsole 进入「CDN 管理 → 查看配置 → 节点部署 → 发布完整快照」，选择**发布节点**，点击「调整缓存」。内存和磁盘分别填写整数 MiB，填 0 关闭对应层。额度由所选机器上的全部站点共享。另一台机器有自己的额度和缓存对象。**发布会同时下发该机所有已放置的站点**，先检查待发布的改动、监听地址和到期策略。空快照会下线该机所有站点。调整额度后无需重启服务。

管理员也可用 `POST /api/v1/admin/cdn/machines/{machine}/releases` 发布。下面的请求体给单机分配 128 MiB 内存和 2 GiB 磁盘。将示例监听地址换成该机的 `--listen` 值。

~~~json
{
  "listen": "192.0.2.10:443",
  "expires_in_seconds": 3600,
  "auto_renew": true,
  "cache_limits": {"memory_mib": 128, "disk_mib": 2048}
}
~~~

省略 `cache_limits` 会继承这台机器最近一次下发的设置，首次省略使用本机默认值。显式调整时两个字段都必填。通过同一路径的 GET 核对版本、`verified`、`expired` 和 `error_code`。显示的额度是该版本的请求值。失败时仍以旧快照为准，下次发布应修正失败的值。节点模块状态的 `cache_memory` 和 `cache_disk` 表明对应层已经启用。

| 层级 | 本机默认值 | 控制台范围 | 计量方式 |
| --- | --- | --- | --- |
| 内存 | 32 MiB | 0 至 4096 MiB | 正文、响应头与元数据估算，最多 65536 条。进程还需要连接、索引、WAF、日志和运行时内存 |
| 磁盘 | 关闭。仅指定目录时为 256 MiB | 0 至 16384 MiB | 按缓存文件长度计入额度，写临时文件前预留空间。条数上限为额度除以 4096 字节，最多 262144 条。另留文件系统块、inode 和其他状态文件的空间 |

本机可在 `EDGE_CDN_ARGS` 中设置 `--memory-cache-bytes`、`--disk-cache-bytes`，单位为字节。显式值同时作为本机默认值和下发硬上限，磁盘非零时最小 1 MiB。`--cache-bytes` 是磁盘参数的旧拼法。超限或无法应用下发额度时，节点拒绝该版本。缩容会淘汰超额对象，即使发布回退也无法恢复已淘汰的文件。升级时先更新工作进程和 EdgeNode，再发布带新字段的快照。

站点的 `public_cache_ttl_seconds` 决定是否允许缓存，0 关闭，最长 3600 秒。仅缓存无请求体的公开 GET。源站需给出 `s-maxage`、`max-age` 或有效的 `Expires` 和 `Date`。缓存扣除已有的 `Age` 和响应年龄。带身份、Cookie、客户端条件请求头的请求绕过缓存。响应有 Set-Cookie、禁止共享的缓存指令，或 `Vary` 含 `Accept-Encoding` 以外字段时也绕过。小对象无声明长度时需完整收齐才能发布。

`Accept-Encoding` 各行的原值与顺序参与缓存键计算，包含权重、禁用项和通配符。缺失和空值分开。子资源携带的 `Referer` 必须是单个同源 HTTPS 地址，不能含用户信息、查询串或片段，原值参与哈希。不同来源页命中不同变体。User-Agent 与客户端提示不作为变体，源站如按这些头区分表示，应显式发送对应 `Vary` 以绕过共享缓存。匿名预热只填充预热请求自身的变体。

1. 请求先做站点授权和 WAF 检查，按站点分区、域名、规范化路径及原始查询串和请求变体查内存。内存未命中再读磁盘，小对象磁盘命中会回填启用的内存层。
2. 两层都未命中时回源，完整传输且符合策略才写入启用的层。两层分别按最近使用情况淘汰。响应头 `X-Edge-Cache` 的 `HIT`、`MISS` 和 `BYPASS` 分别表示命中、尝试填充和旁路。过期小对象可按 ETag 或 Last-Modified 向源站再验证。收到有效 304 后返回完整正文及 `REVALIDATED`，统计计入 HIT。客户端自带的条件请求由源站处理。
3. `--cache-dir DIR` 指定专用目录，否则下发磁盘额度时使用 `$STATE/cache`，这里的 `$STATE` 是工作进程的 `--state`。目录必须为服务用户私有的 0700 目录，禁止符号链接和不相关文件。以 0600 写临时文件、同步并原子替换，重启按文件时间恢复近似淘汰顺序。每次读回检查摘要、有效期和长度。

私有状态目录中的 `namespaces.bin` 只保存当前成功快照的站点内容身份与随机缓存分区映射，并绑定 checkpoint 原始摘要、机器、目标、版本和制品。冷启动仅在全部绑定和文件完整性核对通过时复用原分区，因此重启可继续命中磁盘对象；切源、换代和回滚仍生成新分区，旧内容不能复活。映射缺失、损坏、权限不对或是符号链接时忽略该映射并生成新分区，安全退回缓存未命中。

### 视频、下载和热点请求

- **小对象**正文 1 至 65536 字节的完整 200 响应可进入两层。最多 64 个并发填充。未编码的完整副本也可以返回单段 206。
- **大文件**使用同一磁盘额度和 LRU。先为当前响应的全部正文、元数据和每块 32 字节摘要预留空间。边向访客发送边按 64 KiB 分块写盘，完成后同步并原子发布。读取时按需验证对应块。每进程最多 16 个流式写入，每个队列最多 16 块。队列积压会短暂让出执行时间，满时放弃本次缓存。断流、长度不符、过期或额度缩减取消的文件不会成为命中。已发送响应头后发现后续块损坏时终止该次传输，客户端可重试。
- **拖动与续传**支持 `bytes=100-299`、`bytes=100-` 和 `bytes=-200`。源站返回 206 时要求唯一且精确匹配的 Content-Range、长度和强 ETag。只有 ETag、总长度、内容类型、语言与下载文件名等表示信息一致的分片才可拼接。一个变体保留至多 512 份，单次读取至多打开 32 份。区间未覆盖时转发原 Range，当前不会单独请求缺口。完整覆盖可合成 200。多段 Range、If-Range、无法满足的区间交给源站处理。流式缓存只接受没有 Content-Encoding 的响应。
- **回源合并**在单个工作进程内按站点分区、完整变体和相同区间选一个填充者。最多 1024 个合并键，每键 128 个等待者，最长等待 5 秒。等待者只重查缓存，私有响应不会广播。首请求中止、不可缓存、超时或超过人数时允许独立回源，仍受 256 个并发回源槽位限制。长下载和多节点同时过期可能重复回源。
- **检查范围**启用 CRS 的站点跳过流式磁盘和分片缓存。严格响应检查仍限制为 512 KiB。为大文件准备独立的下载域名和合适的请求规则，保留授权、来源限制与限流。已有下载凭据和个性化内容保持旁路。

在自有测试站点用相同请求头先取完整文件再取片段。检查首次 `MISS`、随后 `HIT`、状态 206 和正确的 Content-Range。另用全新路径只请求相邻两个分片，再读跨界区间。核对源站请求计数、响应字节和重启后的命中。

~~~bash
curl --http2 -sS -D - -o /dev/null https://downloads.example.com/movie.mp4
curl --http2 -sS -D - -o /dev/null -H 'Range: bytes=65535-65537' https://downloads.example.com/movie.mp4
~~~

### 每机缓存统计与空间保护

员工控制台「边缘节点 → 系统与资源 → CDN」展示最近一次采样。接口为 `GET /api/v1/admin/machines/{id}` 的 `modules[].cdn_cache`。有 CDN 统计时 EdgeNode 每 5 秒检查变化并单独上报，完整设备采样仍为 30 秒，列表每 4 秒刷新。节点离线或超过 60 秒显示上次采样。数据反映工作进程累计值，重启清零，持久文件占用会恢复。

命中率为（内存命中 + 磁盘命中）除以（命中 + 未命中），排除旁路和内部预热。合并数只统计等待后命中的请求。两层分别记录占用、额度和容量淘汰，磁盘另列预留、写入成功与失败和平均写入耗时。预留是完整在途流式文件大小。平均值包括排队、校验与同步，不能直接换算为盘的峰值吞吐。

新写入会核对缓存目录所在文件系统的可用块和 inode。预留总容量的 2%（下限 1 MiB，上限 256 MiB），有 inode 统计时至少保留 32 个。低于余量时放弃写入，计入写入失败。此检查不能保证其他进程不会同时抢占空间。Alpine OpenRC 使用私有 tmpfs 作为 `/tmp`，建议给缓存准备持久盘。检测到 tmpfs 或 ramfs 会在日志中提示。安装不自动压盘。[独立磁盘挂载说明](../../deploy/edge-node.README.md)

## HTTP/2 与 HTTP/3

工作进程未传 `--listen` 时仅监听 `127.0.0.1:18443`。需要公开接入时显式配置本机具体地址和端口，发布清单应与此一致。HTTPS 默认在 TCP 上协商 HTTP/1.1 和 HTTP/2。若要开启访客侧 HTTP/3，在 `/etc/edge-node/cdn.env` 的 `EDGE_CDN_ARGS` 末尾加 `--http3`，确认相同 IP 和端口的 UDP 空闲，放行主机和上游防火墙的 UDP 流量，并确认负载均衡器会把同一 QUIC 连接持续送往同一节点。使用 443 时同时保留 TCP 443 和 UDP 443。更改启动参数后用 `systemctl restart edge-cdn` 或 `rc-service edge-cdn restart` 重启该工作进程。UDP 绑定失败会导致启用了此选项的工作进程启动失败。

Quinn、rustls 和 h3 在原有 Rust 进程中接收 QUIC，使用 TLS 1.3 和 ALPN `h3`。关闭 0-RTT 和连接迁移。每个请求流都进入同一套 Pingora 策略、WAF、缓存和计量流程，回源按每个源站独立选择 HTTP、HTTPS 或 HTTP/3。工作进程自行生成 `Alt-Svc`，通告有效期为 300 秒。关闭选项并重启后，成功的站点响应发送 `Alt-Svc: clear`，包括缓存命中。不要将其他进程的 UDP 服务放在同一地址与端口。

启用后重新发布并确认回执。发布探测逐域名检查本机 HTTP/2 和可选的 HTTP/3 握手、协议协商和证书，失败时回退。公网仍需从独立网络验证。使用具备相应协议支持的 curl，对同一个真实站点测试并核对输出版本。

~~~bash
curl --http2 --silent --show-error --dump-header - --output /dev/null --write-out '%{http_version}\n' https://www.example.com/
curl --http3-only --silent --show-error --dump-header - --output /dev/null --write-out '%{http_version}\n' https://www.example.com/
~~~

### HTTP/3 回源

1. 备份并迁移数据库至 025，更新全部 EdgeAPI，再升级 EdgeNode 和 CDN 工作进程。核对机器 CDN 特性中有 `origin_http3`。访客侧的 `http3` 标志和 `--http3` 参数独立于回源。
2. 在客户站点的源站协议中选择 HTTP/3 (QUIC)，API 使用 `scheme=h3`。填写固定公网 IP、UDP 端口、`host_header` 和证书匹配的 `tls_name`。节点本机须用 `--allow-origin IP:PORT` 许可目标，IPv6 加方括号。放行出站及返回的 UDP 流量，更新 CA 包。工作进程读取 `/etc/ssl/certs/ca-certificates.crt`，也可由进程环境的 `SSL_CERT_FILE` 指定信任库。更换后重启工作进程。
3. 发布并访问未缓存路径，核对源站的 h3 记录、响应内容和缓存状态。站点发布回执检查本机监听，外部回源仍需单独验证。回源使用 TLS 1.3、SNI、ALPN h3 和单源站连接复用，不跟随源站 Alt-Svc，禁用 0-RTT。探活使用同一传输。握手失败可换到其他明确配置的源站，单个 h3 源站不会自动尝试同端口 TCP。发送过的 POST 不自动重放。当前不支持升级连接、Expect 和响应尾部字段。回退可把协议改回 HTTPS 并重新发布。

## 发布与检查

以下操作员命令直接使用开发库。请勿将其作为客户接口。示例的项目和权益编号用于测试隔离，尚未核对真实订单、项目归属或域名认领。

~~~bash
cat > "$CDN_STATE/plan.json" <<JSON
{
  "machine": "$MACHINE",
  "base_revision": 0,
  "listen": "127.0.0.1:18443",
  "expires_at": "$(date -u -d '+1 hour' +%FT%TZ)",
  "sites": [{
    "id": "01010101010101010101010101010101",
    "project": "02020202020202020202020202020202",
    "entitlement": "03030303030303030303030303030303",
    "hosts": ["site.test"],
    "certificate_sha256": "$FP",
    "origin": "$ORIGIN",
    "host": "$ORIGIN_HOST",
    "cache_namespace": "04040404040404040404040404040404",
    "public_cache_ttl_seconds": 60,
    "denied_paths": ["/private"]
  }]
}
JSON
"$DEV_DIR/edge-api" cdn-publish-dev "$CDN_STATE/plan.json"
"$DEV_DIR/edge-api" cdn-status-dev "$MACHINE"
~~~

发布命令输出新版本号。重复查询状态，等到 `pending=false`，核对 `verified`、`expired` 和 `last_verified_revision`。校验成功意味着本机已切换快照、逐个 SNI 握手核对证书并完成检查点写入。它无法证明公网 DNS、源站或客户业务成功。状态记录的是历史回执，实时可用性另行探测。空清单表示撤下所有站点，验证成功后没有可服务域名。

~~~bash
curl --noproxy '*' --http2 --cacert "$CDN_STATE/certs/$FP.crt" \
  --resolve site.test:18443:127.0.0.1 -i https://site.test:18443/
kill -TERM "$NODE_PID" "$CDN_PID"
~~~

应看到你配置的源站响应。源站未声明可共享缓存时，返回 `X-Edge-Cache: BYPASS`。使用 `make cdn-smoke` 验证 MISS 和 HIT。停止测试后妥善清理本次临时目录和测试私钥。

## 版本与请求约束

| 范围 | 当前规则 |
| --- | --- |
| 完整快照 | 一机一个 CDN 实例和一组同端口 HTTPS 监听，至多 8 个地址、128 站、256 个精确域名、每站 16 个域名。清单最大 4 MiB。每次发布提交完整站点集合。首次基线为 0，之后用状态中的最新 `revision`，包括失败版本。回滚也发布更高版本 |
| 有效时间 | `expires_at` 为 RFC 3339，提交时须在未来 15 秒至 24 小时内。开发命令使用固定期限。员工 API 和控制台可选自动续期。到期后拒绝新请求。节点失联期间无法即时撤权。一次 CDN 拉取和执行最多等待 20 秒，结果不明时重连核对 |
| 证书与恢复 | 配置预检核对私钥、证书指纹、精确 DNS SAN、有效期和所供链的相邻签名。允许测试自签证书。握手与请求分别核对主机名、项目、站点和权益。预检失败整份拒绝。切换后的本机 TLS 探测失败会回退，探测期间可能短暂对外提供候选。重启校验上次成功的清单，单站密钥损坏时跳过该站，健康状态降级 |
| 回源和路径 | `origin` 为准许的固定公网 IP 和端口，`host` 为回源 Host。开发输入指定 `tls_name` 时启用 HTTPS，另设 `http3: true` 使用 QUIC。两者都验证源站证书和主机名。拒绝 CONNECT、TRACE 和 Upgrade。访问控制、WAF 和路径清理使用同一解码路径，缓存对象键和回源保留原始 URI。拒绝歧义路径或让它们绕过缓存 |
| 缓存 | 站点 TTL 默认关闭，最长 3600 秒。公开小对象可进入两层，较大文件及经验证的单段 206 可流式写盘。两个层级各自执行单机额度。切源、换代和回滚生成新分区。约束见[视频与下载](#视频下载和热点请求) |
| 持久状态 | `current.pb` 记录最后一次成功执行，`namespaces.bin` 绑定并保存该快照的站点缓存分区，`artifacts/` 按摘要保存清单；映射文件为 `0600` 并以私有临时文件原子替换。内存缓存重启后为空，启用的磁盘缓存按上限保留并验证文件。旧发布制品和缓存尚无独立的手动清理命令。设备身份越权边界见 EdgeNode，开发版仍需依靠本机用户信任 |

## 后续边界

客户可通过 API 验证域名、绑定 WAF、申请证书和提交路径清理。托管 DNS 支持 Cloudflare、DNSPod、Bunny DNS 与 RFC 2136。DNSPod 线路和 Bunny 经纬度规则已经在模拟服务商上验证。自动签发目前限单个已验证域名，多域名站点需要覆盖所有主机名的预置证书。`EDGE_ACME_DIRECTORY` 未设置时指向正式 CA，外部联调应显式配置测试目录。开发验收使用本地签发模拟服务和隔离的测试数据库。

员工可将站点放置到多台机器并发布完整快照。每个站点可配置 1 至 8 个固定 IP 源站，支持权重、主动探测、失败冷却和受限重试。每 15 秒轮换探测至多 64 个目标。定向清理按路径或前缀执行并汇总各目标回执。用量分别记录请求数、交付字节数和带宽采样。

员工发布时可设置 `auto_renew=true`，有效期需为 60 至 86400 秒。未设置时使用固定期限，最短 15 秒。控制面只续期在线机器上已验证、未过期、仍为当前版本的非空快照。续期重用已发布的源站和策略，重新核验站点、域名、合同、权益、证书和放置。各站点独立受 `serve_until_ms` 限制。过期快照需显式重发，离线撤权无法立即生效。员工先为站点安排节点与区域。客户可以发布本项目的站点，回滚会基于历史内容创建更高版本。多个区域复制配置和授权，缓存对象各自维护。

预热按目标节点提交，工作进程通过每个已发布域名重新请求并验证缓存命中。当前只覆盖匿名 `Accept: */*`、不带 User-Agent 的缓存变体。预热不计入客户日志和交付量。真实访问日志按机器、站点与发布版本分批持久化，查询仅展示路径，不含查询参数。`--access-log` 控制的是额外的标准错误输出。

托管 DNS 会为符合已发布域名、授权与在线健康条件的区域副本维护 A 和 AAAA 记录。DNSPod 默认线路和 Bunny 经纬度线路由相同的健康副本集合驱动，真实服务商、递归解析器、外部探测、日志导出、商业结算和工作进程自动部署仍待完成。详见[全链路对照](../../docs/spec/cdn-openflare.md)和[引擎设计](../../docs/spec/cdn.md)。

Pages 和 Wasm 留给后续站点能力，当前 `Site.backend` 仅接受 HTTP 或 HTTPS 源站。SmartDNS 预留为独立调度服务。Tunnel 留到网络模块单独设计。当前不会为它们增加进程、开端口或下发路由。

## WAF 规则与生效顺序

### 开启、验证与回退

1. 升级前备份 MariaDB。按[迁移说明](../../deploy/README.md)切换到 `025` 和新版 EdgeAPI，再升级 EdgeNode 和独立的 `edge-cdn`。旧快照可以继续使用原规则。升级后重新发布有 WAF 的站点，才能开始归集规则事件。历史访问日志不会补算。
2. 员工用 `cdn` 角色进入「CDN 管理 → WAF 模板」。快捷按钮可以添加 SQL 注入、跨站脚本、登录限流或机器人验证规则。新建模板页面默认选择「仅记录」。共享模板对可使用它的项目可见，条件里不要填写密钥、真实认证头或客户数据。
3. 客户在项目站点的「运行与策略 → WAF 防护」选择模板，核对条件和模式，保存后发布站点。检查每个区域的回执。保存产生新的站点版本，同名模板更新不会自动替换既有绑定。没有绑定的站点不启用这些规则。
4. 先检查「WAF 安全事件」和「近 24 小时规则统计」，再决定是否切换到「执行规则动作」并重新发布。出现误报时可改为仅记录、选择旧模板或回滚到已验证的站点版本。以上变更都要核对发布结果。调用 API 时显式传入 `mode`。

Pingora 先核验目标主机与 TLS 身份，拒绝 CONNECT、TRACE 和 Upgrade，再检查路径和独立拒绝列表。WAF 通过后才查询缓存或连接源站。命中已有缓存的请求同样经过检查。域名验证、证书和源站许可表的限制始终有效。

### 规则格式

每个模板 1 至 128 条规则，优先级 `priority` 为 0 至 1000000 的不重复整数，从小到大执行。单项用 `kind` 和 `expression`。组合用 `kind: all`（AND）或 `kind: any`（OR）和 2 至 8 个不嵌套的 `conditions`。每个条件含类型和表达式，表达式最多 512 个 UTF-8 字节，整个模板最多 256 个条件。

| 类型 | 表达式示例 | 判定 |
| --- | --- | --- |
| `path_prefix` | `/private/` | 解码一次的路径前缀，区分大小写和末尾斜杠。禁止通配符。歧义路径会被前置校验拒绝或按命中处理 |
| `method` | `POST` | 匹配请求方法。配置时统一为大写 |
| `query_pair` | `debug=true` | 任一查询键值对相等。支持百分号解码和加号表示空格 |
| `header_contains` | `user-agent:ExampleBot` | 同名可读请求头中有一个包含指定文本。头名转小写，内容区分大小写 |
| `client_cidr` | `192.0.2.0/24` | 实际 TCP 对端的 IPv4 或 IPv6 网段 |
| `body_size_gt` | `1048576` | 声明长度大于指定字节数，范围 1 至 1073741824。分块、重复或无效长度头及非空未知长度均按超限处理。此条件不读取正文 |
| `body_contains` | `test-marker` | 原始正文中的文本，区分大小写 |
| `json_pair` | `/user/items/0/id=42` | 等号左边是 JSON Pointer，最多 32 层，`~0` 表示波浪号，`~1` 表示斜杠。右边匹配字符串、数字、布尔值或 null 的文本。仅解析 `application/json` 和 `+json`，其他类型没有 JSON 字段命中 |
| `managed` | `crs-v4-pl1` 至 `crs-v4-pl4` | 内嵌 OWASP CRS 4.25.3。仅允许最后一条独立规则，先在观察模式核对业务流量。 |
| `managed` | `sqli-v1`、`xss-v1` | 固定版本的 SQL 注入或 XSS 特征，检查解码后的路径、查询、原始正文以及解析出的 JSON 键和字符串、URL 编码表单。内置规则只覆盖部分常见特征，不执行用户正则或脚本 |
| `bot` | `automated`、`crawler`、`missing` | 分别识别自动化客户端标记、爬虫标记、缺失或空白的 User-Agent。请求头可自行设置，该信号不能证明身份 |
| `country`、`region`、`asn` | `US`、`US-CA`、`64500` | 用对端地址在本机 MMDB 中查询国家或地区代码、行政区代码或十进制 ASN。无记录时不匹配 |

下面的模板仅对登录路径的 POST 请求计数。每个来源在 60 秒内前 20 次正常处理，第 21 次起记录。若站点采用 `enforce` 则超限返回 429。

~~~json
{
  "name": "登录频率保护",
  "mode": "observe",
  "rules": [
    {
      "priority": 10,
      "kind": "all",
      "conditions": [
        { "kind": "path_prefix", "expression": "/login" },
        { "kind": "method", "expression": "POST" }
      ],
      "rate_limit": { "requests": 20, "window_seconds": 60 },
      "action": "block"
    }
  ]
}
~~~

### 处理结果与边界

- `observe` 只记录。`enforce` 下 `log` 继续检查，`block` 直接返回 403，带限流的 `block` 在超限时返回 429。`challenge` 需要有效的验证凭据。阻断后停止匹配，已记录的其他规则仍会回传。
- `rate_limit` 可加在任意规则上。计数单位为单个工作进程、站点、规则内容和对端 IP，从第一次匹配开始固定计时。`requests` 允许 1 至 1000000，`window_seconds` 允许 1 至 3600。相同规则续期保留计数，进程重启清空，多节点独立计算。最多保留 65536 个活跃窗口，满时新键按超限处理。前置代理或 NAT 可能将多个访客合并为一个来源。WAF 不采信 `X-Forwarded-For`。
- 只有需要检查正文时才预读。AND 中其他条件不匹配、OR 中其他条件已命中时可跳过读取。要求未压缩且最多 64 KiB，HTTP/1.1、HTTP/2 和 HTTP/3 通过检查后按原字节回源。未声明长度时在读取过程中检查上限。文件上传和流式接口应单独设计规则范围。遇到无效 JSON（含重复键）、正文超限、不支持的内容编码、128 个预读槽位已满时，执行拦截或验证的规则分别返回 400、413、415、503。仅记录时标记 `uninspected` 并继续。读取超时 10 秒或正文已截断时终止请求，以免转发不完整内容。
- 人机验证对无正文 GET 返回 403 和同源图片验证页，需要 JavaScript。其他方法在验证前返回 403，不自动重发写请求。预留 `/.well-known/edge-waf/verify`，不要占用或在站点路径拒绝列表中覆盖它。五位数字验证票据有效 120 秒，只能尝试一次。验证成功后写入 `__Host-EdgeClearance`，带 Secure、HttpOnly、SameSite=Strict 和 Path=/，有效 300 秒。它绑定主机、站点、策略内容、对端 IP 和 User-Agent，进入缓存或源站前被移除。通过后继续执行其他规则。
- 同一站点、规则和来源每分钟最多签发 15 次验证，验证提交按站点和来源每分钟最多 30 次，最多并发读取 128 个提交。工作进程最多持有 8192 张待验证票据和 32768 个已验证凭据。重启、切换工作进程或容量淘汰后可能需重新验证。多节点应保证一次验证过程落到同一工作进程。图形验证只适合降低简单自动化请求的频率，无法替代账号认证和上游流量防护。
- 地址库由运营自行提供、授权和更新。在每台目标节点的 `EDGE_CDN_ARGS` 追加 `--geo-mmdb /usr/share/GeoIP/GeoLite2-City.mmdb --asn-mmdb /usr/share/GeoIP/GeoLite2-ASN.mmdb`。仅国家规则也可使用 Country 库，行政区要求 City 库，ASN 要求 ASN 库。只启用需要的参数。更新文件后重启该工作进程。缺少必需库时拒绝激活新快照。

### 事件与统计

运营使用 `/api/v1/admin/cdn/sites/{site}`，客户使用 `/api/v1/projects/{project}/cdn/sites/{site}`。在对应路径后追加 `/waf-events` 查看分页事件，追加 `/waf-stats` 查看最近 24 小时的规则计数。两者均支持 `limit` 和 `cursor`。统计按模板 ID、优先级和处理结果分组。同一请求可以产生多个事件，次数不等于独立访客数或请求数。

处理结果包括 `observe`（仅记录）、`block`（拦截）、`rate_limit`（限流）、`challenge`（要求验证）、`cleared`（验证放行）、`uninspected`（未检查放行）和 `reject_body`（正文无法检查而拒绝）。状态码表示该请求的最终结果。源站或独立路径拒绝返回的 403 不会据此生成 WAF 拦截事件。

事件随访问日志异步回传，EdgeAPI 按下发时的历史站点版本校验规则并在同一事务入库，重复批次不重复计数。事件只有请求编号、模板编号、优先级、处理结果、时间、方法、路径和状态码，不包含完整 IP、查询串、请求头或正文。路径仍可能包含业务标识。统计只覆盖已收到的事件，24 小时窗口不会清理历史记录。批次受本地缓冲和磁盘容量约束，应监控积压和数据库容量。`--access-log` 只控制额外的标准错误输出。

### 计量积压与日志留存

工作进程按 Pingora 已发送的正文增量和请求完成数计量，每秒汇总同一权益、站点和发布上下文的交付量，取批内最高秒值。每 5 秒持久化已完成的秒桶，当前秒在下轮或停机时提交。回源回调只能观测到上次写入后的累计发送量，采样精度受回调间隔和传输缓冲影响。

计量待传目录每页最多 64 批、8 MiB。单次提交超时 5 秒，失败后从 1 秒退避至最多 60 秒。积压超过 5 分钟或达到文件数水位的 75% 时向标准错误输出告警。达到 16,384 批、1 GiB、剩余空间不足 64 MiB 或 inode 不足时暂停封新批，已落盘批次仍可上报。未封批的计量暂留内存，进程异常退出可能丢失。通过 `usage/quarantine` 排查损坏文件和序号缺口。请先备份隔离文件和序号检查点，再按服务端收据核对，避免重置序号或跳过缺口。

每个 API 日志接收服务最多并发写入 4 批。新批次写入时按站点、小时和缓存状态汇总。统计窗口为最近 24 小时，首尾不完整的小时及升级前的批次按原时间戳查询。归档普通明细的保留期默认为 30 天，按采样和接收时间中较晚者计算。时间到达不会自动删除。计量原始凭证、访问批次摘要、缓存汇总、关联 WAF 事件的原始访问行和复核记录持续保留，另行按租户需求审核留存期限。访问路径中的 `/s/` 后缀在新日志和归档中替换成 `[redacted]`。

在受限运维主机使用 EdgeAPI 的配置执行下列操作。为每个数据库使用独立、由执行账户持有的持久化目录，权限 0700。每批一个 0600 文件。默认每次最多 64 批，可用 `--batch-limit` 设置 1 至 512 批。重复执行导出命令直至处理数为零。监控未归档批次数、主库及归档盘的剩余空间和最旧批次年龄，持续增长时检查作业频率和容量。

~~~bash
edge-api archive-cdn --config "$CONFIG" --output "$ARCHIVE_DIR" --retention-days 30
~~~

独立备份归档目录并核对文件可恢复后，按组织留存策略决定是否执行以下命令。它会再次核对归档文件、已登记摘要与数据库内容，逐批事务清理已导出的普通明细。WAF 事件和复核外键禁止级联删除。保留数据库备份和归档文件，恢复依赖对应数据库内的原始批次。

~~~bash
edge-api archive-cdn --config "$CONFIG" --output "$ARCHIVE_DIR" --retention-days 30 --prune
edge-api archive-cdn --config "$CONFIG" --output "$ARCHIVE_DIR" --restore-batch "$BATCH_ID"
~~~

实现见[模板编译](../api/internal/cdn/waf_rules.go)、[请求顺序](src/proxy.rs)、[匹配引擎](src/waf.rs)及[事件查询](../api/internal/cdn/waf_events.go)。


### OWASP CRS 运行边界

编译时嵌入[固定规则包](crs/manifest)。启用时按等级校验摘要、加载文件、编译规则并共享只读引擎。需要可写的私有临时目录 `/tmp`。每次检查使用独立事务，跨缓存及回源路径执行。最多 32 个并发事务，每次计算超时 3 秒。超时任务退出前继续占用名额。

模板和站点均执行并选用 block 时，在回源前限制请求体为 64 KiB，发出响应头前最多缓冲 512 KiB 未压缩内容，超限、无法解码或检查失败时拒绝请求。回源等待上限 30 秒。请给下载、长连接和压缩流量使用单独的策略。观察模式保留响应流式发送，超限时记录未检查。命中按模板优先级汇总，安全中心在干预时另显示检查阶段和最多 16 个数字规则编号。严格模式拒绝命中的缓存对象时，同时移除内存和磁盘副本。[官方回归及已知差异](../../tools/crs/README.md)独立于代理联调，不能据此宣称全部规则语义等价。
