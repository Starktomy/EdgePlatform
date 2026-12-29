# Edge CDN 开发版运行手册

`edge-cdn` 用 Rust 和 Pingora 0.9.1 直接接收 HTTPS 请求。纯 CDN 节点运行两个进程。Go `edge-node` 持有机器凭据，通过 mTLS 双向 gRPC 接收指令、拉取清单、持久化并转交回执。Rust 进程通过 `worker.sock` 提供本机控制接口，在内存中选择证书、匹配站点、查缓存和回源。没有 OpenResty、Lua、远程 CDN 管理端口或额外的网络隧道。

## 一条命令验收

在仓库根运行。构建需要 Linux、Rust 和 Cargo 1.93 或更新版本、C 编译环境、Perl、Make、CMake、pkg-config、OpenSSL 和 protoc。缺少 protoc 时可使用仓库的 Python 依赖。检查另需 rustfmt、Clippy。集成验收还需 Linux 网络命名空间权限、iproute2、unshare、nsenter、Go 1.27.5、Python 3.12+、Node.js 22.12+、支持 HTTP/2 的 curl、MariaDB 客户端和隔离的 MariaDB 测试实例。

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
npm --prefix apps/portal ci
npm --prefix apps/console ci
export TEST_DB_SOCKET=/path/to/test-mariadb.sock
make cdn-check
make cdn-smoke
~~~

- `make cdn` 单独构建开发程序，默认输出 `apps/cdn/target/debug/edge-cdn`。设置了 `CARGO_TARGET_DIR` 时使用该目录。优化构建可运行 `cargo build --locked --release --manifest-path apps/cdn/Cargo.toml`。
- `make cdn-check` 运行格式、Clippy 和 Rust 单测。Rust 类型从仓库的共享 proto 生成。修改契约后同时运行 `make proto` 更新 Go 代码。
- `make cdn-smoke` 建立临时库、两个完整的 EdgeAPI 副本、真实注册节点和独立网络命名空间中的测试源站。两个命名空间通过 veth 相连，均无默认路由。自动验证同端口两套 TLS 证书、HTTP/2、跨站拒绝、缓存隔离、HTTP 切换到 HTTPS 源站、私钥权限、候选拒绝、重启恢复、控制副本切换、缓存换代、空清单下线，以及离线到期后重启仍拒绝访问。结束时清理本次临时资源。测试账户须能创建和删除测试库。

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
  --cache-dir "$CDN_STATE/cache" --cache-bytes 268435456 &
CDN_PID=$!
"$DEV_DIR/edge-node" run --state "$STATE" --cdn-state "$CDN_STATE" &
NODE_PID=$!
~~~

开发版要求两个进程以同一个本地用户运行并互验 Unix 对端 UID。私有目录为 0700，socket、清单和密钥为 0600。证书链使用 PEM，叶子排第一，文件名取叶子 DER 的 SHA-256 小写十六进制值。示例预置 PEM 私钥并只发布指纹。托管证书走另一条路径，控制服务按机器身份加密封装证书链和私钥，EdgeNode 校验指纹、私钥、SAN、时间及链签名后写入私有证书目录。这里用的自签证书仅供回环测试。

**仅支持固定公网源站。** API 在创建、更新、发布和制品分发时校验，EdgeNode 和 Rust 进程分别复核。禁止回环、私网、共享地址、链路本地、云平台保留地址、文档网段、IPv4 映射 IPv6 等特殊地址。完整规则见[共享排除表](../../contracts/netpolicy/excluded.cidr)，IPv6 仅接受 `2000::/3` 内的非排除地址。工作进程在启动和加载快照时还会排除本机接口地址，接口地址变化后应重新加载配置。运营方应通过出口防火墙限制可访问目标，禁止将管理服务、节点公网地址及转发到内网的网关加入列表。不同租户如果需要不同授权范围，请使用独立的节点池。

可以重复传入 `--allow-origin IP:PORT`。监听和回源地址均须明确指定，变更清单无法扩大该列表。加 `--access-log` 可在 stderr 打印站点编号、响应码、发送字节和缓存命中标记，默认关闭。代理共机时另外传入 `edge-node run` 的 `--proxy-state`，各模块使用独立目录和独立发布队列。

`--cache-dir DIR` 启用可选磁盘缓存，未指定时仅使用内存缓存。目录不存在时创建，已有目录必须属于当前用户且权限为 `0700`，不能是符号链接，也不能包含非本缓存格式的文件。目录不符合要求时拒绝磁盘层并退回仅内存运行，不影响正常回源。缓存文件以 `0600` 写入，采用同目录临时文件、同步和原子替换；启动时校验摘要、响应头、写入时间、有效期和内容长度，命中时再按需读回。`--cache-bytes` 指定缓存文件内容总字节上限，默认 256 MiB，允许 1 MiB 到 16 GiB，默认最多 4096 条。进程内按最近使用顺序淘汰，重启后按文件写入时间恢复近似顺序。替换已有对象时先移除旧文件，写入期间不会超过配置的内容上限。运行期间磁盘写满或单次读写失败只使本次绕过或未命中，不影响回源响应。

私有状态目录中的 `namespaces.bin` 只保存当前成功快照的站点内容身份与随机缓存分区映射，并绑定 checkpoint 原始摘要、机器、目标、版本和制品。冷启动仅在全部绑定和文件完整性核对通过时复用原分区，因此重启可继续命中磁盘对象；切源、换代和回滚仍生成新分区，旧内容不能复活。映射缺失、损坏、权限不对或是符号链接时忽略该映射并生成新分区，安全退回缓存未命中。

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
| 完整快照 | 一机一个 CDN 实例和一个 HTTPS 监听，至多 128 站、256 个精确域名、每站 16 个域名。清单最大 4 MiB。每次发布提交完整站点集合。首次基线为 0，之后用状态中的最新 `revision`，包括失败版本。回滚也发布更高版本 |
| 有效时间 | `expires_at` 为 RFC 3339，提交时须在未来 15 秒至 24 小时内。开发命令使用固定期限。员工 API 和控制台可选自动续期。到期后拒绝新请求。节点失联期间无法即时撤权。一次 CDN 拉取和执行最多等待 20 秒，结果不明时重连核对 |
| 证书与恢复 | 配置预检核对私钥、证书指纹、精确 DNS SAN、有效期和所供链的相邻签名。允许测试自签证书。握手与请求分别核对主机名、项目、站点和权益。预检失败整份拒绝。切换后的本机 TLS 探测失败会回退，探测期间可能短暂对外提供候选。重启校验上次成功的清单，单站密钥损坏时跳过该站，健康状态降级 |
| 回源和路径 | `origin` 为准许的固定公网 IP 和端口，`host` 为回源 Host。指定 `tls_name` 时启用 HTTPS 并验证源站证书和主机名。拒绝 CONNECT、TRACE 和 Upgrade。访问控制、WAF 和路径清理使用同一解码路径，缓存对象键和回源保留原始 URI。拒绝歧义路径或让它们绕过缓存 |
| 缓存 | 默认禁用，站点 TTL 上限 3600 秒。限明确声明 public 和 max-age 的完整 GET 200 小对象。带身份、Cookie、Range、Vary 或不支持的头时旁路。内存至多 512 条、每对象 64 KiB、64 个并发填充。指定 `--cache-dir` 后额外使用有上限的磁盘层，文件按含站点随机 namespace 的摘要寻址，切源、缓存换代和回滚不会读出旧内容；重启后仍保留未过期对象。磁盘故障不影响回源 |
| 持久状态 | `current.pb` 记录最后一次成功执行，`namespaces.bin` 绑定并保存该快照的站点缓存分区，`artifacts/` 按摘要保存清单；映射文件为 `0600` 并以私有临时文件原子替换。内存缓存重启后为空，启用的磁盘缓存按上限保留并验证文件。旧发布制品和缓存尚无独立的手动清理命令。设备身份越权边界见 EdgeNode，开发版仍需依靠本机用户信任 |

## 后续边界

客户可通过 API 验证域名、绑定 WAF、申请证书和提交路径清理。托管 DNS 支持 Cloudflare、DNSPod、Bunny DNS 与 RFC 2136。DNSPod 线路和 Bunny 经纬度规则已经在模拟服务商上验证。自动签发目前限单个已验证域名，多域名站点需要覆盖所有主机名的预置证书。`EDGE_ACME_DIRECTORY` 未设置时指向正式 CA，外部联调应显式配置测试目录。开发验收使用本地签发模拟服务和隔离的测试数据库。

员工可将站点放置到多台机器并发布完整快照。每个站点可配置 1 至 8 个固定 IP 源站，支持权重、主动探测、失败冷却和受限重试。每 15 秒轮换探测至多 64 个目标。定向清理按路径或前缀执行并汇总各目标回执。用量分别记录请求数、交付字节数和带宽采样。

员工发布时可设置 `auto_renew=true`，有效期需为 60 至 86400 秒。未设置时使用固定期限，最短 15 秒。控制面只续期在线机器上已验证、未过期、仍为当前版本的非空快照。续期重用已发布的源站和策略，重新核验站点、域名、合同、权益、证书和放置。各站点独立受 `serve_until_ms` 限制。过期快照需显式重发，离线撤权无法立即生效。员工先为站点安排节点与区域。客户可以发布本项目的站点，回滚会基于历史内容创建更高版本。多个区域复制配置和授权，缓存对象各自维护。

预热按目标节点提交，工作进程通过每个已发布域名重新请求并验证缓存命中。当前只覆盖匿名 `Accept: */*`、不带 User-Agent 的缓存变体。预热不计入客户日志和交付量。真实访问日志按机器、站点与发布版本分批持久化，查询仅展示路径，不含查询参数。`--access-log` 控制的是额外的标准错误输出。

托管 DNS 会为符合已发布域名、授权与在线健康条件的区域副本维护 A 和 AAAA 记录。DNSPod 默认线路和 Bunny 经纬度线路由相同的健康副本集合驱动，真实服务商、递归解析器、外部探测、日志导出、商业结算和工作进程自动部署仍待完成。详见[全链路对照](../../docs/spec/cdn-openflare.md)和[引擎设计](../../docs/spec/cdn.md)。

Pages 和 Wasm 留给后续站点能力，当前 `Site.backend` 仅接受 HTTP 或 HTTPS 源站。SmartDNS 预留为独立调度服务。Tunnel 留到网络模块单独设计。当前不会为它们增加进程、开端口或下发路由。

## WAF 规则与生效顺序

在员工站用 `cdn` 角色进入「CDN 管理 → WAF 模板」创建版本。客户在项目站点选择有权使用的一个模板和生效模式，保存后发布站点，逐台核对新版本回执。未绑定模板时没有自定义 WAF 规则。同名模板的新版本不会自动替换已有绑定。最终模式由站点绑定决定，省略时按 `enforce` 处理。

每个模板有 1 至 128 条规则。优先级为 0 至 1000000 的不重复整数，数值越小越先检查。每条只有一个匹配条件，条件之间独立。下表为配置示例，安装时不会写入这些规则。

| 类型 | 示例表达式 | 判定 |
| --- | --- | --- |
| `path_prefix` | `/private/` | 对解码一次的路径做区分大小写的字符串前缀匹配，无通配符。末尾的斜杠也参与匹配。无法安全解码的路径按命中处理，可能已被更早的路径检查拒绝 |
| `query_pair` | `debug=true` | 任一查询参数名和值均相等，支持百分号解码和加号表示空格。只检查 URL 查询串 |
| `header_contains` | `user-agent:ExampleBot` | 头名转为小写，检查同名请求头中可读的字符串是否包含指定内容，内容区分大小写 |
| `client_cidr` | `192.0.2.0/24` | 匹配实际 TCP 对端的 IPv4 或 IPv6 网段。未使用 X-Forwarded-For，前置代理可能使多个访客被识别为同一个地址 |
| `body_size_gt` | `1048576` | 限制声明长度，单位字节，阈值可设 1 至 1073741824。仅大于阈值才命中。存在 Transfer-Encoding、重复或无效长度头，以及非空且无长度的流式请求也按超限处理。不会解析正文内容 |

Pingora 先核验目标主机与 TLS 站点身份，拒绝 CONNECT、TRACE 和 Upgrade，执行路径检查和独立的拒绝列表，再执行 WAF。通过后才查询缓存或连接源站。已有缓存对象同样受保护。

- `observe` 模式下，`block` 和 `log` 命中均继续处理请求。
- `enforce` 模式下，`log` 继续检查后续规则，遇到首条命中的 `block` 立即返回 HTTP 403。
- 只有启动 `edge-cdn` 时加上 `--access-log`，才会额外向标准错误输出站点编号与 `waf=observe` 或 `waf=block`。默认关闭。这类记录没有规则编号或请求参数。常规访问日志中的 403 也可能来自路径策略或源站。

目前没有预置的 SQL 注入、XSS 等托管特征库，也没有请求正文内容检查、按 IP 限频、机器人挑战或多条件组合规则。新策略可先在测试站点以观察模式验证，再切换到拦截并重新发布。不要在平台共享的模板中填写密钥或真实认证头。

实现见[模板和站点绑定](../api/internal/cdn/waf.go)、[请求处理顺序](src/proxy.rs)及[规则匹配](src/waf.rs)。
