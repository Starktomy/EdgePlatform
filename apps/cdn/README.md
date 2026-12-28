# Edge CDN 开发版运行手册

`edge-cdn` 用 Rust 和 Pingora 0.9.1 直接接收 HTTPS 请求。纯 CDN 节点运行两个进程。Go `edge-node` 持有机器凭据，通过 mTLS 双向 gRPC 接收指令、拉取清单、持久化并转交回执。Rust 进程通过 `worker.sock` 提供本机控制接口，在内存中选择证书、匹配站点、查缓存和回源。没有 OpenResty、Lua、远程 CDN 管理端口或额外的网络隧道。

## 一条命令验收

在仓库根运行。构建需要 Linux、Rust 和 Cargo 1.93 或更新版本、C 编译环境、Perl、Make、pkg-config、OpenSSL 和 protoc。缺少 protoc 时可使用仓库的 Python 依赖。检查另需 rustfmt、Clippy。集成验收还需 Go 1.27.5、Python 3.11+、Node.js 22.12+、支持 HTTP/2 的 curl、MariaDB 客户端和隔离的 MariaDB 测试实例。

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
- `make cdn-smoke` 建立临时库、双控制进程、真实注册节点和回环源站。自动验证同端口两套 TLS 证书、HTTP/2、跨站拒绝、缓存隔离、HTTP 切换到 HTTPS 源站、私钥权限、候选拒绝、重启恢复、控制副本切换、缓存换代、空清单下线，以及离线到期后重启仍拒绝访问。结束时清理本次临时资源。测试账户须能创建和删除测试库。

## 手动启动

先按[本地接入步骤](../../docs/development.md)运行 `make dev` 并完成节点注册。保留开发栈和注册状态目录，同一目录只运行一个 EdgeNode。以下命令在仓库根、同一 Bash 终端执行，使用和开发栈相同的测试数据库 socket 与用户。将下方示例值替换为本次实际值。设置 `DEV_DIR`、`EDGE_DEV_DB` 为日志中 `Local test files` 与 `Development database` 的值。`MACHINE` 使用注册输出的 32 位十六进制编号，`STATE` 指向已经注册的节点状态目录。

~~~bash
export EDGE_DEV_DIR="$DEV_DIR"
export EDGE_DEV_DB=edge_dev_0123456789abcdef
export TEST_DB_SOCKET=/path/to/test-mariadb.sock
MACHINE=0123456789abcdef0123456789abcdef
STATE=/path/to/enrolled-node
make cdn
CDN_STATE="$(mktemp -d)"
mkdir -m 700 "$CDN_STATE/certs" "$CDN_STATE/www"
printf '%s\n' 'hello from origin' > "$CDN_STATE/www/index.html"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=site.test \
  -addext subjectAltName=DNS:site.test \
  -out "$CDN_STATE/leaf.crt" -keyout "$CDN_STATE/leaf.key"
FP="$(openssl x509 -in "$CDN_STATE/leaf.crt" -outform DER | sha256sum | cut -d' ' -f1)"
chmod 600 "$CDN_STATE/leaf.crt" "$CDN_STATE/leaf.key"
mv "$CDN_STATE/leaf.crt" "$CDN_STATE/certs/$FP.crt"
mv "$CDN_STATE/leaf.key" "$CDN_STATE/certs/$FP.key"
python3 -m http.server 18092 --bind 127.0.0.1 --directory "$CDN_STATE/www" &
ORIGIN_PID=$!
"${CARGO_TARGET_DIR:-apps/cdn/target}/debug/edge-cdn" --state "$CDN_STATE" \
  --machine "$MACHINE" --listen 127.0.0.1:18443 --allow-origin 127.0.0.1:18092 \
  --cache-dir "$CDN_STATE/cache" --cache-bytes 268435456 &
CDN_PID=$!
"$DEV_DIR/edge-node" run --state "$STATE" --cdn-state "$CDN_STATE" &
NODE_PID=$!
~~~

开发版要求两个进程以同一个本地用户运行并互验 Unix 对端 UID。私有目录为 0700，socket、清单和密钥为 0600。证书链使用 PEM，叶子排第一，文件名取叶子 DER 的 SHA-256 小写十六进制值。私钥为本地预置的 PEM。控制服务只发送指纹。这里用的自签证书仅供回环测试。源站只开放示例的 `www` 目录。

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
    "origin": "127.0.0.1:18092",
    "host": "origin.test",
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
kill -TERM "$NODE_PID" "$CDN_PID" "$ORIGIN_PID"
~~~

应看到 `hello from origin`。示例 Python 静态源站没有声明可共享缓存，返回 `X-Edge-Cache: BYPASS`。使用 `make cdn-smoke` 验证 MISS 和 HIT。停止测试后妥善清理本次临时目录和测试私钥。

## 版本与请求约束

| 范围 | 当前规则 |
| --- | --- |
| 完整快照 | 一机一个 CDN 实例和一个 HTTPS 监听，至多 128 站、256 个精确域名、每站 16 个域名。清单最大 4 MiB。每次发布提交完整站点集合。首次基线为 0，之后用状态中的最新 `revision`，包括失败版本。回滚也发布更高版本 |
| 有效时间 | `expires_at` 为 RFC 3339，提交时须在未来 15 秒至 24 小时内。当前需手动续发。到期后拒绝新请求。节点失联期间无法即时撤权。一次 CDN 拉取和执行最多等待 20 秒，结果不明时重连核对 |
| 证书与恢复 | 配置预检核对私钥、证书指纹、精确 DNS SAN、有效期和所供链的相邻签名。允许测试自签证书。握手与请求分别核对主机名、项目、站点和权益。预检失败整份拒绝。切换后的本机 TLS 探测失败会回退，探测期间可能短暂对外提供候选。重启校验上次成功的清单，单站密钥损坏时跳过该站，健康状态降级 |
| 回源和路径 | `origin` 为准许的固定 IP 和端口，`host` 为回源 Host。指定 `tls_name` 时启用 HTTPS 并验证源站证书和主机名。拒绝 CONNECT、TRACE 和 Upgrade。路径按原始前缀拒绝，启用规则时拒绝含编码、点段或歧义分隔符的路径 |
| 缓存 | 默认禁用，站点 TTL 上限 3600 秒。限明确声明 public 和 max-age 的完整 GET 200 小对象。带身份、Cookie、Range、Vary 或不支持的头时旁路。内存至多 512 条、每对象 64 KiB、64 个并发填充。指定 `--cache-dir` 后额外使用有上限的磁盘层，文件按含站点随机 namespace 的摘要寻址，切源、缓存换代和回滚不会读出旧内容；重启后仍保留未过期对象。磁盘故障不影响回源 |
| 持久状态 | `current.pb` 记录最后一次成功执行，`namespaces.bin` 绑定并保存该快照的站点缓存分区，`artifacts/` 按摘要保存清单；映射文件为 `0600` 并以私有临时文件原子替换。内存缓存重启后为空，启用的磁盘缓存按上限保留并验证文件。旧发布制品和缓存尚无独立的手动清理命令。设备身份越权边界见 EdgeNode，开发版仍需依靠本机用户信任 |

## 后续边界

客户自助发布、域名验证、自动证书与加密分发、外部探测、多源健康切换、WAF、按 URL 清理、商业计量和升级保活尚待实现。设计详见[全链路对照](../../docs/spec/cdn-openflare.md)和[引擎设计](../../docs/spec/cdn.md)。

Pages 和 Wasm 留给后续站点能力，当前 `Site.backend` 仅接受 HTTP 或 HTTPS 源站。SmartDNS 预留为独立调度服务。Tunnel 留到网络模块单独设计。当前不会为它们增加进程、开端口或下发路由。
