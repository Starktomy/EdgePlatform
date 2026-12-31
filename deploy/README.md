# EdgeAPI 对等副本部署与恢复

**每个副本只运行一个 `edge-api serve` 进程。** 它提供客户站、员工站、设备控制、订单履约、ACME 和 CDN 配置续期。支持单机和多副本。需要故障接管时，在至少两台独立机器上运行相同版本。任一副本退出后，其余副本可以处理两站请求，EdgeNode 可以连接其他地址。所有副本同时运行后台任务，通过数据库事务、任务认领和租约协调。

~~~text
浏览器 ── 两个域名 ── 冗余 HTTPS 入口 ──┬── EdgeAPI A ──┐
                                        └── EdgeAPI B ──┴── MariaDB 唯一写入口
EdgeNode ── 主动建立 gRPC 连接 ───────────── 任选 A 或 B
~~~

| 通道 | 示例 | 部署要求 |
| --- | --- | --- |
| 客户和员工浏览器 | `portal.example.net`、`console.example.net` | 各自的 HTTPS 域名、证书、同源 API 和 Cookie。两个域名均能路由到全部副本 |
| 负载均衡器 | 浮动地址 `192.0.2.10`，两台入口回源地址 `192.0.2.21` 和 `192.0.2.22` | 托管高可用入口或两台 HAProxy 配合地址接管。单台入口仍会造成单点故障 |
| EdgeAPI | `192.0.2.11`、`192.0.2.12` | 每台独立监听门户 8443、控制台 9443 和设备 7443。限制网站后端只接受入口和探测器连接 |
| 设备控制 | `control-a.example.net:7443`、`control-b.example.net:7443` | 各自指向一台副本。设备直连，控制流由 EdgeAPI 终止 mTLS，无需管理隧道 |
| 数据 | `writer.db.example.net:3306` | 指向同一逻辑库的唯一可写主库。部署方负责复制、隔离旧主、切换和备份 |

示例地址、域名、邮箱和文件名都需要按环境核对。入口切换可能打断在途请求。客户端应查询请求结果，支持幂等键的操作以原请求内容和原键重试。节点控制流会重连并增加会话代次。

**验收范围**覆盖同机独立进程、真实 HAProxy、MariaDB 只读与停机重启、两库复制追平后受控切换、跨库逻辑恢复。跨主机入口漂移、数据库自动选主和整机房故障仍需在部署环境演练。SMTP 使用本地 TLS 中继验证。公网 CA、客户 DNS 和支付渠道未参与这组验收。

## 选择部署方式

**单机 Docker / 1Panel 部署**推荐直接使用[1Panel 零脚本单机编排](docker/1panel/README.md)（内置 `edge-api migrate --bootstrap` 自动生成集群密钥、设备 CA 与管理员凭据，无 Python 依赖）。

需要多机高可用或自定义挂载时，使用 [Docker Compose](docker/edge-api/README.md) 每台主机运行一个基于 Alpine 的非特权容器，按下文准备数据库、集群密钥和站点配置，使用容器手册里的启动命令。使用 systemd 时，按下文安装到 `/opt/edge-api`。两种方式共用相同的配置字段和数据库迁移流程。

Alpine 主机也可直接使用同一份 `edge-api-linux-<arch>.tar.gz` 中的 `setup-openrc.py`。按[Alpine 依赖说明](edge-node.README.md#alpine-linux-与-openrc)准备持久化环境，本机数据库模式还需 MariaDB 服务和 `mariadb-client`。将下文的一键安装入口替换为 `package/setup-openrc.py`，使用 `rc-service edge-api status` 和 `edge-api ready` 核对副本。容器部署无需安装 OpenRC。节点另用[节点安装手册](edge-node.README.md#alpine-linux-与-openrc)。

## systemd 一键安装

适用于全新主机。每台主机准备一次输入目录，运行对应命令即可完成账号、密钥、配置、服务启用和启动检查。脚本随 amd64 和 arm64 的发布包交付。按仓库 README 的下载步骤验证来源、校验外层摘要、解包到 `package/`。设置 `ARCHIVE`、`VERSION` 和导出的 `EDGE_RELEASE_SHA256`。脚本再次验证实际安装的包、架构和内部清单。已有配置、已有服务或版本目录会阻止首次安装。已有部署按[滚动更新](#滚动更新与回退)操作。

| 模式 | 适用主机 | 脚本操作 |
| --- | --- | --- |
| `single` | 一台 EdgeAPI，任意数量的 EdgeNode | 初始化设备 CA 和主密钥，签发本机控制证书，迁移空库，启动并验证两站 HTTPS |
| `init` | 多副本中的第一台 | 初始化同一套集群材料，使用独立账号迁移共享的空 MariaDB，签发本机证书并启动 |
| `join` | 其余每台 EdgeAPI | 使用同一集群材料签发独立的控制证书，先核对数据库结构、站点绑定与活动密钥，再启动。无需迁移账号 |
| `node` | 每台独立的 EdgeNode | 注册机器身份，按需启用路由、代理和 CDN 服务。见[节点安装](edge-node.README.md) |

**准备环境。** 使用 root 和 Linux systemd。需要 Python 3.11.4+（tarfile 支持 data 过滤器）、Bash、OpenSSL、GNU tar、coreutils、awk、diff、util-linux、useradd。脚本不会安装系统软件、更改 DNS、替换既有服务或自动开放端口。准备有效的两个网站域名、证书链与密钥、控制域名。需要注册、找回密码或邮箱验证时再配置隐式 TLS 的 SMTP 中继。网站证书链需在本机受信任。端口低于 1024 时使用独立入口转发到非特权的 HTTPS 监听。

### 单机

默认在本机使用已启动的 MariaDB 和 `mariadb` 客户端。root 需能通过指定 Unix socket 登录数据库。脚本新建数据库和仅有该库读写权限的服务账号，使用本地数据库 root 执行首次迁移。数据库名与运行账号必须尚未使用。单机也可按多副本的数据库设置连接现有 TLS 写入口上的空库。

~~~bash
INPUT=/root/edge-bootstrap
install -d -m 0700 "$INPUT"
install -m 0600 package/edge-api.single.json "$INPUT/server.json"
~~~

编辑 `server.json` 中的域名、端口和数据库参数，保留包内文件路径。示例直接访问 `https://portal.example.net:8443` 和 `https://console.example.net:9443`。通过反向代理提供标准 443 时，两个 `origin` 用不带端口的实际 HTTPS 域名，`listen` 仍用内部地址和端口，`trusted_proxy_ips` 只填真实入口地址。若希望后端站点使用 HTTP，设置对应站点的 `tls` 为 `false`，删除该站点的证书字段，并至少配置一个可信入口地址。入口必须覆盖 `X-Forwarded-For` 并发送单个 `X-Forwarded-Proto: https`。员工站应限制来源。

将以下文件放在输入目录，全部由 root 持有，使用 `0600` 或 `0400`。目录不允许其他账号读取。脚本不接受命令行密码。

| 文件 | 内容 |
| --- | --- |
| `portal.pem`、`portal.key` | 客户站证书链和匹配的私钥 |
| `console.pem`、`console.key` | 员工站证书链和匹配的私钥 |
| `admin-password` | 仅在指定 `--admin-email` 时需要。员工初始密码至少 12 个字符，最多 72 个 UTF-8 字节 |
| `db-password` | 本机 socket 模式会生成该文件，输入目录中先不要创建。远程数据库使用实际运行账号密码 |

~~~bash
package/setup-systemd.py single "$ARCHIVE" "$VERSION" "$INPUT"
cat "$INPUT/initial-admin.json"
~~~

默认生成 `superadmin`，登录凭据保存在首台主机输入目录的 `initial-admin.json`，权限为 `0400`。密码登录后请修改密码，验证成功再删除该文件。也可在安装时指定 `--admin-email` 并提供 `admin-password`，此时没有自动生成的凭据。超级管理员可操作全部后台模块，包括管理机器、查看收款、处理退款和直接发布网络计划。单机模式没有副本接管能力。

### 多副本

每台使用相同域名、完整的 `control.endpoints` 列表（2 到 32 个不同的控制域名）、共享 TLS 数据库和集群密钥。每台主机设置自己的监听 IP。用 `edge-api.example.json` 作为 `server.json`，准备上表的网站和数据库文件。使用私有数据库 CA 时增加 `db-ca.pem`。使用系统信任库时删除配置中的 `ca_file`。预先按[数据库权限要求](#初始化-mariadb)创建远端空库和两个账号。首台另需 `migrator-password`，默认迁移用户名为 `edge_migrator`，可用 `--migrator` 指定。

~~~bash
# A 主机
package/setup-systemd.py init "$ARCHIVE" "$VERSION" /root/edge-bootstrap \
  --control-host control-a.example.net
cat /root/edge-bootstrap/initial-admin.json
~~~

加密备份首台输入目录中生成的 `cluster/`。通过安全渠道将其完整分发到其余主机的输入目录，保持目录 `0700`、文件 `0600`。仅复制集群材料，各副本独立生成 `control/server.key`，迁移密码和首次员工密码留在首台。已有集群加入副本时必须使用当前有效的主密钥和设备 CA。先完成正在进行的密钥轮换。

~~~bash
# B 主机
package/setup-systemd.py join "$ARCHIVE" "$VERSION" /root/edge-bootstrap \
  --control-host control-b.example.net
~~~

两个站点的 `/readyz` 都返回 200 后再将该副本[接入负载均衡](#接入负载均衡和节点)。网站入口和数据库复制、故障切换仍需独立配置。每台副本均可处理请求和后台任务，`init` 与 `join` 只区别首次安装流程。多副本模式与单机模式都支持一台控制机连接多台 EdgeNode。

**失败恢复。** 脚本保留输入目录中的集群密钥和数据库密码以供核对。安装器在服务启动或双站检查失败时回退程序与单元，保留数据库、已创建的账号和配置。若已有 `/etc/edge-api/server.json` 且尚无 `current`，修复问题后用 `EDGE_API_READY_CONFIG=/etc/edge-api/server.json package/install.sh api "$ARCHIVE" "$VERSION"` 重试启动。若在迁移期间停止，先检查迁移记录，保留原密钥，按手工流程完成或从备份恢复。不要重复初始化集群或盲目删除数据库。安装成功后将密钥和恢复资料加密备份，清理临时密码及分发副本。

## systemd 安装

以下为自定义环境的手工安装流程，已运行一键脚本的主机跳过。

在仓库根目录构建。需要 Linux、Go 1.27.5、Python 3.11+、Node.js 22.12+、npm 和 GNU Make。发布包包含 API、两个网站、建表文件、配置样例、密钥脚本、systemd 单元、HAProxy 配置和本手册。节点使用 `make node-bundle` 单独发布，包内包含管理进程、三个工作进程、五个 systemd 单元和[按模块安装说明](edge-node.README.md)。节点本版必须和 EdgeAPI 配套升级。

~~~bash
npm --prefix apps/portal ci
npm --prefix apps/console ci
make api-bundle
sha256sum "dist/edge-api-linux-$(go env GOARCH).tar.gz"
~~~

要让向导支持从发布站在线下载，请先构建并核验同一提交的四个 `edge-node-{linux,alpine}-{amd64,arm64}.tar.gz`，放进 `dist/`。以版本 `1.0.6` 为例，执行 `EDGE_NODE_ARCHIVES=dist EDGE_RELEASE_TAG=v1.0.6 make api-bundle`。标签须与 `contracts/release/version.go` 一致。CI 在打包两种架构的 API 前校验四个包，并比对 API 包、容器与独立安装脚本的内容。缺失节点制品时，发布构建会失败。未指定发布标签和归档目录的源码构建保留离线模板，仅可搭配已独立核验来源和摘要的 `--archive` 文件使用。固定控制地址的副本默认从 `/opt/edge-api/current/install-node.sh` 加载脚本。自定义安装目录时，在 `control.node_installer` 设置该脚本的绝对路径。接口会填入本集群公开 CA 和经校验的全部控制端点。

将包和可信构建记录中的摘要分开传递。安装前核对外部摘要。包内 `SHA256SUMS` 校验解压的文件，不能替代来源验证。以下为 amd64 新主机示例。设置 `VERSION` 为这次发布的唯一版本号，解压到新目录。升级时先阅读下方的滚动更新步骤。

~~~bash
set -eu
VERSION=replace-with-release-id
ARCHIVE=/var/tmp/edge-api-linux-amd64.tar.gz
RELEASE="/opt/edge-api/releases/$VERSION"
install -d -m 0755 /opt/edge-api/releases
mkdir -m 0755 "$RELEASE"
tar --no-same-owner -xzf "$ARCHIVE" --strip-components=1 -C "$RELEASE"
(cd "$RELEASE" && sha256sum -c SHA256SUMS)
ln -s "$RELEASE" "/opt/edge-api/.next-$VERSION"
mv -Tf "/opt/edge-api/.next-$VERSION" /opt/edge-api/current
~~~

首次部署为服务建立独立的无登录账号。安装目录由 root 管理，服务仅有读取和执行权限。以下命令配合上面的手工解包步骤，在每台全新主机上以 root 执行。若服务账号、密钥、已迁移数据库和配置都已准备好，也可单独使用包内 `install.sh api ARCHIVE VERSION` 完成首次安装和启动。脚本依赖 `flock`，遇到已有 `current` 会拒绝覆盖。手工解包和安装脚本只选一种。

~~~bash
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin edge-api
install -d -o root -g edge-api -m 0750 /etc/edge-api /etc/edge-api/cluster /etc/edge-api/control
install -o root -g edge-api -m 0640 /opt/edge-api/current/edge-api.example.json /etc/edge-api/server.json
install -m 0644 /opt/edge-api/current/edge-api.service /etc/systemd/system/edge-api.service
~~~

## 生成与分发密钥

在安全的管理环境以受控账号运行一次 `init`。`keys.sh` 依赖 Bash 和支持 Ed25519 的 OpenSSL。目标目录必须尚不存在。后续增加副本只执行 `issue`，新证书要覆盖该副本的设备域名。

~~~bash
umask 077
install -d -m 0700 /secure/edge-bootstrap
cd /secure/edge-bootstrap
KEYS=/opt/edge-api/current/keys.sh
"$KEYS" init cluster
"$KEYS" issue cluster control-a.example.net control-a
"$KEYS" issue cluster control-b.example.net control-b
~~~

| 文件 | 持有方和用途 |
| --- | --- |
| `cluster/web.key` | 所有副本使用同一文件。按客户与员工分别派生身份密钥和分页游标密钥 |
| `cluster/control.key` | 所有副本使用同一文件。用于 SMTP、订阅凭据、代理、路由、托管 DNS 和证书等持久数据 |
| `cluster/machine-ca.pem`、`cluster/machine-ca.key` | 所有副本持有设备 CA PEM 集合。与 `machine-ca.key` 匹配的证书用于签发和续签机器凭据，其余已登记证书只作为重叠验证材料；向 EdgeNode 只分发公共证书集合 |
| `control-a/server.pem`、`control-a/server.key` | 只发给 A，安装到 `/etc/edge-api/control/`。B 使用 `control-b` 的证书与私钥 |
| 门户、控制台和数据库证书 | 单独提供。两站后端证书的 SAN 分别覆盖各自对外域名，入口信任其签发链 |

将两份主密钥和设备 CA 加密备份，限制恢复权限。生成的主密钥为两个独立的 48 字节随机值，以无填充 base64url 保存。自带主密钥解码后至少 32 字节。设备 CA 有效期 3650 天，控制证书有效期 365 天。提前告警，并按下方 staged/commit/retire 流程轮换主密钥与设备 CA。控制密钥提交时，EdgeAPI 在同一事务中重新加密 SMTP 设置。其他使用旧密钥的会话、游标、派生凭据和加密数据需要提前备份、重新签发或重建。设备 CA 提交后仍保留旧 CA 作为验证材料，直到显式退役。

将 `cluster` 和本副本的材料经受控渠道分发至各自的主机。示例从仅 root 可读的临时目录安装。A、B 各自的源目录中只放本机的 `control` 文件。不要把私钥放进仓库、镜像、发布包、日志或命令行。

~~~bash
SRC=/run/edge-bootstrap
for item in cluster/web.key cluster/control.key cluster/machine-ca.key control/server.key \
            portal.key console.key db-password
do
    install -m 0400 -o edge-api -g edge-api "$SRC/$item" "/etc/edge-api/$item"
done
for item in cluster/machine-ca.pem control/server.pem portal.pem console.pem db-ca.pem
do
    install -m 0640 -o root -g edge-api "$SRC/$item" "/etc/edge-api/$item"
done
~~~

服务读取的密码和私钥必须是绝对路径、普通文件、归执行账号所有，权限为 `0400` 或 `0600`，文件本身不能是符号链接。密码使用单行文本。完成分发并核对备份后，清除临时副本。

## 初始化 MariaDB

先创建独立的空数据库。实测版本为 MariaDB 11.8.6。各副本连接同一个写入口。每个服务进程的运行连接池最多使用 24 个数据库连接，另为迁移、备份、维护及切换留出余量。

- 运行账号 `edge_service` 只需该库的 `SELECT, INSERT, UPDATE, DELETE`。不要授予绕过只读的权限。远程连接须使用 TLS。
- 迁移账号 `edge_migrator` 在目标库另需 `CREATE, ALTER, REFERENCES`。使用单独凭据，平时不给 API 进程。迁移环境需能读取目标库元数据。
- TCP 使用 `address`、`password_file` 和可选 `ca_file`，校验证书和主机名。省略 CA 文件时使用系统信任库。使用本机 Unix socket 时改用绝对路径 `socket`，去掉 `address` 和 `ca_file`，可使用 socket 身份认证。
- [1Panel 单机编排](docker/1panel/README.md)默认通过外部 Docker 网络连接 MariaDB。若配置中同时省略 `database.address` 和 `database.socket`，EdgeAPI 和迁移命令会读取 `EDGE_DB_HOST` 及 `EDGE_DB_PORT`（默认 `3306`）；同机 Docker 内网未开启 MariaDB TLS 时可设置 `EDGE_DB_TLS=local-plain`，跨主机或公网连接仍须保持 TLS（`required`）。显式配置的连接方式优先。新建环境时两个命令使用同一个写入口，各自保留独立的密码文件。

从 `migrate.example.json` 创建 `/etc/edge-migrations/migrate.json`，只配置 `database`。本例由 root 在一台部署机上执行，使用专用数据库账号。密码文件 `/etc/edge-migrations/db-password` 必须归该命令的执行者所有。先核对目标库名和主机再执行。

~~~bash
cd /opt/edge-api/current
./edge-api migrate --config /etc/edge-migrations/migrate.json --schema "$PWD/schema.sql"
~~~

`migrate` 验证本版本锁定的 SQL 摘要，在写库上获取互斥锁，初始化业务表和默认机器池。后续 SQL 迁移以编号、源摘要和结构摘要写入 `edge_schema_migrations`，重复执行只应用未完成版本。`serve` 每次启动检查全部迁移记录和结构摘要。遇到无迁移记录的非空库、未完成的迁移或结构漂移会退出。保留失败现场，恢复到已核实的备份或重新准备空库。不要手工填完成标记或把开发库直接接入。

逻辑备份使用 [mariadb-dump 的单事务快照](https://mariadb.com/docs/server/clients-and-utilities/backup-restore-and-import-clients/mariadb-dump#single-transaction) 导出 InnoDB 表，边写入边计算 SHA-256，成功后登记到 `backup_manifests`。备份文件使用 `0600` 权限且拒绝覆盖。备份、恢复和迁移共用同一写库上的互斥锁。执行期间也要暂停其他工具发起的 DDL。清单过期时间仅供保留策略使用，增量日志、物理快照和过期清理由运维系统管理。

恢复前，从可信的备份清单取得 SHA-256。只导入可信来源的 SQL，摘要校验无法判断 SQL 是否安全。目标应使用独立空库和只授权该库的账号。命令先将常规文件复制到临时快照，校验通过后才允许导入。请为 `TMPDIR` 预留至少一份备份的空间。含有表、视图、例程或事件的库均会被拒绝，即使只剩迁移表。导入后自动核对迁移记录和结构。若中途失败，保留现场并改用新空库重试。

两条命令默认超时一小时，可按数据量设置 `--timeout`。示例中 `720h` 为 30 天。

~~~bash
edge-api backup --config /etc/edge-api/server.json \
  --output /secure/backups/edge-$(date -u +%Y%m%dT%H%M%SZ).sql \
  --expires 720h
edge-api restore --config /etc/edge-restore/server.json \
  --input /secure/backups/edge-20261229T000000Z.sql \
  --sha256 REPLACE_WITH_VERIFIED_SHA256
~~~

## 配置并启动副本

按 `edge-api.example.json` 编辑两台主机的 `/etc/edge-api/server.json`。配置为严格 JSON，最大 64 KiB，拒绝未知、重复、大写字段和 `null`。

1. 将 `database` 改为运行账号。两台主机的 `portal.listen` 和 `console.listen` 各填自己的内网 IP 和端口。`origin` 使用相同的外部 HTTPS 地址，两个网站主机名必须不同，使用小写域名，无路径、尾部斜杠或显式默认端口 `:443`。`static_dir` 指向相应的已构建目录。
2. `tls` 默认是 `true`，保持私有 HTTPS 监听。设置为 `false` 时，EdgeAPI 仍要求公网 `origin` 为 HTTPS，并且只接受可信入口发送的单个 `X-Forwarded-Proto: https`。`trusted_proxy_ips` 只填写后端实际看到的入口源 IP，每项一个地址，HTTP 回源至少包含入口和本机健康检查所用的回环地址。受信入口必须覆盖整个 `X-Forwarded-For`，只留一个真实客户端 IP。匿名请求限速按单个进程、单个网站计算，统一限速需另在入口配置。
3. 两台主机的 `control.endpoints` 填相同的有序列表，包含 1 到 32 个不重复的 `host:port`，每个地址均应可由节点访问。本机证书至少匹配其中一个地址。`listen` 使用本机 IP 和端口。确认示例中的 `0.0.0.0:7443` 符合本机网络策略。
4. 新安装无需在 `server.json` 或环境变量中填写 SMTP 凭据。请在服务启动后[首次配置邮件](#首次配置邮件)。旧部署保留原配置直至完成导入。
5. 所有副本使用相同的 ACME 目录。`EDGE_ACME_DIRECTORY` 默认指向正式 Let's Encrypt。联调时在启动前通过 systemd 覆盖文件指向测试目录，使用独立 DNS 区域。恢复演练中应隔离外部 DNS、CA 和邮件出口，防止后台任务触达真实客户。

启动前，用服务账号运行 `edge-api check-config --config /etc/edge-api/server.json` 校验密钥、控制证书、网站证书和前端文件。默认只读取本机文件。首次安装可在迁移前加 `--empty` 检查运行账号可见的目标库没有表。加入已启动的集群时加 `--join` 核对迁移、站点绑定和已激活的密钥。命令不写入集群身份、不启动任务、不监听端口。启动后再用 `edge-api ready` 检查两个 HTTPS 站点。

使用固定网站地址时，首次启动的副本会在 `settings_versions` 绑定两个站点的 `origin`，并在 `platform_key_versions` 初始化 `web`、`control`、`machine_ca` 各一个 `active` 版本。其他副本必须观察同一 active 集合，否则拒绝启动。监听地址和叶证书可以不同。运行中的副本持续把本地观察写入 `platform_key_observations`，并自动读取配置路径旁的 `.next` 暂存材料。请在启动第一台之前核对绑定内容。长期运行的 `serve` 从文件加载密钥，开发环境变量不会覆盖这些文件。服务不会自动建表、预置员工和套餐或启用模拟支付。

**1Panel 的 HTTP 回源模式**省略两个网站的 `origin`，由 OpenResty 挑选网站并保留公网 Host。两站均需配置 `tls: false` 和可信代理地址，所有副本共享安装时生成的 `cluster_id` 作为数据库绑定标识。网站域名无需写入部署文件。新安装使用 `control.managed: true`，保留控制监听地址及设备 CA 材料，省略静态控制地址与证书。管理员在「平台设置 → 节点控制」保存域名后，副本签发自己的控制证书，端口固定为 7443。未配置时网站可以正常启动，节点注册不可用。固定地址及独立控制证书的多副本部署在设置页只读。详见[1Panel 手册](https://github.com/Starktomy/EdgePlatform/tree/main/deploy/docker/1panel)。

在一台机器上为每位操作员单独创建员工账号。可选角色为 `machine`、`network`、`superadmin`、`cdn`、`proxy`、`finance`、`catalog`、`customers`、`support`。默认由三名不同员工提交和审批网络计划。通过 `create-staff --role superadmin` 创建的账号拥有全部后台权限，可直接发布 BGP 和 WireGuard 计划，并在员工站的「网络管理 → 网络变更审批」切换双人审批。关闭后 `network` 也能直接发布，重新开启会立即约束尚未发布的计划。其他业务角色不具备网络发布权限。

**从旧版升级前**，请先核对已有的全局 `superadmin` 账号。所有有效的超级管理员都将获得[全部后台权限](../apps/console/README.md)，包括财务和客户数据访问。仅负责网络的员工请使用 `network`。升级所有 EdgeAPI 副本并刷新管理站即可，无需重新建号或写入额外角色。

使用安装程序自动生成的管理员时，跳过手动创建。独立运行 `edge-api migrate` 时，可加 `--initial-admin-file /root/edge-bootstrap/initial-admin.json`，该路径须位于迁移账号可写的私有目录中。手动执行 `create-staff` 默认关闭邮箱二次验证，已配置邮件的部署可显式指定 `--email-mfa`。下例先将本次员工密码通过受控方式写入 `/run/edge-staff/password`，目录归 `edge-api` 且权限为 `0700`，文件归该账号且权限为 `0400`。密码至少 12 个字符且不超过 72 个 UTF-8 字节。创建后清理该文件。

~~~bash
runuser -u edge-api -- /opt/edge-api/current/edge-api create-staff \
    --config /etc/edge-api/server.json --role superadmin \
    --email network-admin@example.net --password-file /run/edge-staff/password
~~~

在每台主机依次执行以下命令。第一台可用后再启动第二台。单元以专用账号运行 `edge-api serve --config /etc/edge-api/server.json`，异常退出后等待 5 秒重试。

~~~bash
systemd-analyze verify /etc/systemd/system/edge-api.service
systemctl daemon-reload
systemctl enable --now edge-api.service
systemctl status edge-api.service
runuser -u edge-api -- /opt/edge-api/current/edge-api ready --config /etc/edge-api/server.json
~~~

### 首次配置邮件

直接登录管理站，进入「平台设置 → 邮件与通知」填写 SMTP 地址（如 `smtp.example.net:465`）、发件邮箱和认证信息。中继使用隐式 TLS，认证需支持 AUTH PLAIN。免认证中继将用户名与密码都留空。客户注册、邮箱找回和邮箱二次验证依赖邮件。初始密码登录和修改密码可在配置 SMTP 前完成。

点击「发送测试邮件并保存」。初始账号将测试邮件发送到发件邮箱，其他账号发送到登录邮箱。只有中继接受测试邮件后才会存储配置。修改地址或用户名时需重新输入密码。其他副本通常约 5 秒内生效。

邮箱二次验证默认关闭。需要时在「账户安全」中开启。自动生成的账号首次开启时填写真实邮箱，提供当前密码并完成邮件验证，成功后用真实邮箱登录。关闭时也需验证当前密码和邮箱验证码。每次更改密码或二次验证设置都会使该账号的所有会话失效。旧版员工统一验证策略不自动迁移，升级后请核查每个账号的设置。

**旧版本升级**时，先备份数据库和匹配的控制密钥。迁移至 `026` 后，首台启动的 EdgeAPI 会将原有 `smtp` 和 `password_file` 加密导入 MariaDB。已存在的设置不会被部署文件覆盖。核对设置页、测试收信并确认新登录成功后，再移除各副本 `server.json` 的整个 `smtp` 段和原 `smtp-password` 文件。保留与备份时间点匹配的控制密钥。

### 升级与密钥轮换

滚动升级使用包内 `upgrade.sh`。它会把新版本解压到独立目录，验证包内清单，原子切换符号链接，重启服务，并可用 `/readyz` 验证。仅在切换后发生启动失败、就绪超时或服务失活时回退。提供就绪地址时，脚本最多尝试十次，仅接受 HTTP 200。务必让探测域名在升级主机上直接解析到本机副本，避免入口把请求转发给其他健康实例。升级前仍需按下方步骤摘除入口、确认另一副本可用，并核对数据库迁移兼容性。

脚本同步更新所选服务的 systemd 主单元，失败后还原旧单元和发布目录链接。主机定制放在 drop-in 中。脚本只管理标准单元，使用自定义实例模板的主机需逐实例升级。用独立取得的 `EDGE_RELEASE_SHA256` 核对脚本实际解压的归档。回退不会撤销数据库迁移、配置或密钥。

~~~bash
/opt/edge-api/current/upgrade.sh api /secure/releases/edge-api-linux-amd64.tar.gz 2026.12.29-1 \
  /opt/edge-api https://portal.example.net/readyz
~~~

可选的[签名自动升级](updates.md)使用独立 Ed25519 发布公钥、带期限的通道清单和本机递增序号。默认不启用定时器。

密钥轮换分为 `stage`、`commit`、`retire` 三个阶段。数据库只在 `platform_key_versions` 保存 purpose、revision、SHA-256 digest 和状态，不保存密钥本身；副本通过 `platform_key_observations` 报告当前观察。命令和脚本只输出 purpose、revision、state 或 digest，不输出密钥内容。

1. 先备份数据库、当前主密钥和设备 CA。在受控环境执行一次 `rotate-keys.sh` 生成待提交材料；不要在每台副本分别执行，否则会生成不同密钥。脚本使用临时文件、精确权限 `0400`、同步和不覆盖发布生成 `.next` 文件。
2. 把相同的 `.next` 文件分发到每个副本原配置路径旁，例如 `/etc/edge-api/cluster/web.key.next`。文件归 `edge-api` 所有且权限为 `0400`。机器 CA 的 `.next` bundle 包含新 CA 和现有验证 CA。
以下 `edge-api` 命令应以 `edge-api` 账号执行（例如加 `runuser -u edge-api --`），因为服务只接受归执行账号所有的私有文件。

3. 在一台可连接写库的副本上登记暂存版本。命令验证格式、密钥独立性、CA 与私钥匹配、重叠信任和依赖关系，然后记录为 `staged`：

~~~bash
/opt/edge-api/current/edge-api keys stage --config /etc/edge-api/server.json --purpose web
/opt/edge-api/current/edge-api keys stage --config /etc/edge-api/server.json --purpose control
/opt/edge-api/current/edge-api keys stage --config /etc/edge-api/server.json --purpose machine_ca
~~~

   `stage` 默认读取配置路径旁的 `.next`。也可通过 `--file`（`machine_ca` 同时使用 `--key-file`）指向外部私有文件；命令验证后以 `0400` 原子复制到对应 `.next`，不覆盖内容不同的已有暂存文件。

4. 轮换前确保所有副本运行同一支持密钥版本观察的 EdgeAPI 版本。所有运行副本在心跳中读取 `.next` 并报告观察。`commit` 要求至少一个存活副本，且每个存活副本对三个 purpose 都报告同一 active 版本、对目标 purpose 报告相同 staged revision 与 digest；`machine_ca` 还必须报告包含旧验证 CA 的重叠 bundle。任一运行副本不一致时拒绝激活：

~~~bash
/opt/edge-api/current/edge-api keys commit --config /etc/edge-api/server.json --purpose web
~~~

   `commit` 在一个事务中把旧 `active` 置为 `retiring`、新版本置为 `active`。运行副本检测到变化后会短暂返回 `/readyz` 503、排空旧 HTTPS 连接并以新密钥重建 HTTP 与 gRPC 服务；设备控制流会重连。停机或未拿到相同材料的副本重启时会因 active 集合不一致而拒绝服务。
5. 所有副本都在新 active 集合上就绪后，显式 retire 上一版本：

~~~bash
/opt/edge-api/current/edge-api keys retire --config /etc/edge-api/server.json --purpose web --revision 1
~~~

   Web 和控制密钥在 `commit` 后即不再被接受，`retiring` 只表示等待清理的旧版本。两者提交时都会撤销有效登录会话。会话摘要绑定 Web 密钥和登录端，本次升级需一次性重新登录，避免长时间混跑新旧版本。轮换 Web 密钥也会使旧 CSRF 令牌、验证码失效。轮换控制密钥前需要安排订阅、代理、路由等派生凭据的重新签发和旧密文配置重建，并同步更新安全助手固定的验签公钥。SMTP、控制域和事件去重密钥在事务内重新加密。升级前的历史事件只在原密钥仍有效且内容匹配时转换旧摘要，冲突事件保留待核查，不影响获取新策略。
6. 全副本就绪后，用临时文件加 `mv -T` 原子替换各主机的活动文件并移除对应 `.next`，为下一次轮换腾出暂存路径。机器 CA 的证书和私钥是两个文件，无法作为一次原子 rename 完成；应在排空窗口执行，或继续使用已提交的 `.next`，等维护窗口再安装活动路径。

设备 CA 轮换时，API 和节点都需要重叠信任：

1. 在 API 主机分发新的 `machine-ca.pem.next`（含新 CA 与现有验证 CA）和 `machine-ca.key.next`，执行 `keys stage --purpose machine_ca`。新 bundle 保留旧 CA，私钥匹配新证书。
2. 在提交前把同一份公共 bundle 更新到每个节点。停止节点服务后以同一低权限账号执行 `edge-node trust --ca /etc/edge-node/machine-ca.pem --state /var/lib/edge-node`，再启动服务。`trust` 会拒绝不能验证当前节点证书的 bundle，并以 0600 状态文件原子保存。
3. 执行 `keys commit --purpose machine_ca`。服务端仍接受旧 CA 签发的 mTLS 证书，但开始用新 CA 签发和续签设备证书；节点续签后会把客户端证书切换到新 CA。
4. 在受控目录把已提交的 `machine-ca.pem.next` 与 `machine-ca.key.next` 安装为新的 CA bundle 和活动私钥，再用 `keys.sh issue` 为每个副本重新签发控制证书并原子安装。仍由旧 CA 签发的控制证书在 retire 旧 CA 后会令副本不就绪。
5. 确认在线节点均已换发新证书后执行：

~~~bash
/opt/edge-api/current/edge-api keys retire --config /etc/edge-api/server.json \
    --purpose machine_ca --revision 1
~~~

   API 立即从有效信任集合移除旧 CA；之后可把节点 bundle 精简为只含新 CA。若设备尚未全部过渡，不要执行 retire；旧设备会立即无法建立 mTLS 控制连接。

## 接入负载均衡和节点

在两台入口主机上核对 `haproxy.cfg` 的地址、域名、证书和后端列表。`/etc/haproxy/edge-web.pem` 包含覆盖两站的前端证书链与私钥，`edge-web-ca.pem` 包含后端证书的受信 CA。仅允许服务账号读取私钥。模板采用 HTTPS 回源并校验主机名，对未知 Host 返回 403。禁用包含完整订阅路径、令牌、Cookie、密码和验证码的日志。用 `haproxy -c -f /etc/haproxy/haproxy.cfg` 校验配置后按所在系统方式启用。

两个入口池分别检查 `GET /readyz`，连续两次失败摘除，连续两次成功重新接入。`GET /livez` 只检查进程能否响应。探测必须使用正确的 TLS 和 Host，两个路径也接受 HEAD。`/readyz` 检查站点 origin 绑定、`platform_key_versions` 单一 active 集合、本地观察与 active 集合是否一致、数据库可访问性、全局只读标志和证书期限。停机排空、密钥提交/退役等待或依赖检查失败时返回 503。它不验证 SMTP 交付或数据库所有写权限。

运行池每次建立物理连接都核对稳定的站点 origin 集群身份和可写状态；活动密钥集合由启动、就绪探测和副本观察循环单独核对。切换写库时必须终止通往旧库的池连接并隔离旧主。避免在同一条后端连接上透明切换不同数据库。只读或集群标记不匹配的目标会被拒绝。连接不可用时业务 API 返回可重试的 503，客户端须保留原幂等键。

从允许回源的主机逐一核对。`--connect-to` 保留对外 Host 和 TLS 主机名，同时连接真实后端端口。

~~~bash
for ip in 192.0.2.11 192.0.2.12
do
    curl --noproxy '*' --fail --cacert /etc/haproxy/edge-web-ca.pem \
        --connect-to "portal.example.net:443:$ip:8443" https://portal.example.net/readyz
    curl --noproxy '*' --fail --cacert /etc/haproxy/edge-web-ca.pem \
        --connect-to "console.example.net:443:$ip:9443" https://console.example.net/readyz
done
~~~

HAProxy 模板只包含流量转发和探测。若用浮动地址，需要另行实现地址接管，并保证备机能按设计绑定该地址。单独演练入口故障，确认两个域名均可切换。使用托管入口时保留相同的 Host、TLS 回源校验和客户端 IP 处理。

设备管理员在员工站创建机器并签发一次性令牌，或签发受限的批量发现令牌（Discovery Token）。先按[节点安装手册](edge-node.README.md)安全传输令牌文件，向导生成的命令只引用文件路径。常规接入可直接在管理站向导复制 `install-node.sh`（通过 `/api/v1/public/node-installer` 下载，零 Python 依赖）或 [Docker EdgeNode](docker/edge-node/README.md) 命令。需要离线手工部署时，通过可信渠道在节点放置 `machine-ca.pem` 和令牌文件，以同一个低权限账号执行注册与后续运行，`/var/lib/edge-node` 为其私有持久目录。以下命令使用单独构建的 `edge-node`。

~~~bash
edge-node enroll --endpoints control-a.example.net:7443,control-b.example.net:7443 \
    --ca /etc/edge-node/machine-ca.pem --token-file /run/edge-node/enrollment.token \
    --state /var/lib/edge-node
~~~

核对机器编号后删除令牌文件。若注册响应丢失，在令牌有效期内保留相同状态、令牌和 CA 重试。初次注册使用服务端 TLS、一次性令牌和节点密钥持有证明，后续控制流和续签使用 mTLS。由节点的服务管理器持续运行以下命令，并在员工站发起一次链路探测。

~~~bash
edge-node run --state /var/lib/edge-node
~~~

**本版 EdgeAPI 和 EdgeNode 需要配套升级。** 节点在当前控制连接上提交带会话编号和代次的遥测。混用新旧版本时，设备信息、容量和模块状态可能停止刷新，路由健康也会等待新探测。升级后核对采样时间和各模块状态。

节点在本地保存密钥和待确认回执。不要给不同机器复制同一状态目录。此命令只启动管理连接，路由、CDN 和代理还需配套的本机工作进程与状态目录。

## 滚动更新与回退

**从 027 或更早版本升到 029 需要停写窗口。** 028 增加域名租约、CDN 小时汇总和归档字段，并保护 WAF 事件及其复核记录。029 按历史明细回填 `usage_totals`，为新代理发布建立授权绑定索引。

1. 先用近期备份在隔离库计时，预留表变更、临时空间和索引空间。`edge-api migrate` 的数据库操作默认时限为一小时，可根据演练用 `--timeout 2h` 等调整。记录待核验支付、退款和履约。核对数据库、密钥和配置的同一恢复点。
2. 从入口摘除旧副本，排空任务并停止全部旧 API 写入，做最终备份后在写库执行一次迁移。旧副本不会维护新汇总。核对迁移账本至 029、各项目历史用量和金额，再启动同版 API 副本。失败时保留现场，按恢复点恢复兼容的数据库、程序和密钥。
3. 重新登录两站并验证各副本的 `/readyz`、新用量和节点回执。按批升级节点及其工作进程，重新发布代理快照。旧加密快照无法精确回填发布绑定，重新发布并收到新回执前，部分线路可能仍显示待生效。若同时轮换控制密钥，同步更新宿主机安全助手的固定验签公钥并核对新策略。

迁移 `027_discovery_tokens.sql` 增加受限批量发现令牌表（支持 `max_uses` 1–100、24 小时过期与随时吊销），用于节点向导批量注册。迁移 026 新增加密平台设置，升级后按[邮件配置说明](#首次配置邮件)检查导入。迁移 023 在支付尝试中增加派发时间，024 保存最近一次 CDN 缓存采样，025 为源站增加 HTTP/3 标记，已有 HTTP 和 HTTPS 源站保持原协议。先排空旧 EdgeAPI 副本的续费任务并备份数据库，再执行迁移，最后启动同版本的所有副本。旧版本无法识别新迁移，回退前须恢复兼容的数据库。

关闭自动续费后，已经发出的扣款仍可能结算。已有渠道交易号的未决订单会继续查询状态，撤销授权后不会再发起扣款。如果渠道响应丢失且没有交易号，请核对支付尝试、签名回调和渠道账单，再处理未决记录。迁移不会推断历史派发时间。

迁移 021 增加安全策略、事件、名单目标、执行回执与误报复核。迁移 022 增加 CRS 规则编号、阶段和时间索引。已有大量访问记录时先在恢复副本上测量表变更耗时与磁盘余量。[安全中心部署与验收](security.md)

迁移 `020_cdn_waf_events.sql` 记录发布时的站点版本并增加 WAF 事件表。升级前先备份数据库。旧副本会拒绝未知迁移，需安排切换窗口，先停止旧 API 写入、迁移并启动新版 API，再升级 EdgeNode 和 CDN 工作进程，最后重新发布有 WAF 的站点。旧批次不会补造历史事件。涉及新规则的快照需使用新版工作进程。回退程序前先恢复兼容的数据库和站点版本。

迁移 `019_auth_request_budgets.sql` 给所有副本增加共享的认证请求计数。使用数据库时间，从首次请求起 60 秒内，同一邮箱在客户站和员工站分别允许 10 次密码登录，每种验证邮件最多 4 次，敏感操作确认密码最多 6 次。找回密码仍按每分钟一次单独限制。超过限额返回 429，拒绝请求不会延长计时。成功与失败的请求都会占用次数。入口仍需限制连接和总请求量。

迁移 `018_proxy_contract_terms.sql` 记录订阅、正向代理账号和线路授权是否跟随合同期限。旧对象默认保留固定期限，升级后新建的对象默认跟随续费与续费退款。先备份并排空旧副本，再更新所有 EdgeAPI 实例，使续费、退款和期限调整在同一事务中完成。迁移不会自动修改已有合同、凭据或发布版本。

客户访问策略接口沿用现有加密快照格式，但旧 `edge-proxy` 会拒绝同一账号更换访问策略 ID 的版本。启用订阅和正向代理账号的“访问限制”前，先升级目标节点的 `edge-proxy`，确认旧配置继续生效。被拒绝的版本保留上一份已确认配置，直到快照到期或发布新版本。

迁移 `017_proxy_egress.sql` 区分已有的本机出口映射与新管理的共享池。先更新所有 EdgeAPI 实例和目标代理节点，再登记出口池。旧实例无法区分待选地址和生效地址。节点仍须本地配置允许使用的源地址。详见[节点部署手册](edge-node.README.md)。

迁移 `016_catalog_revision.sql` 为现有商品初始化并发编辑版本。首次部署后，用 `edge-api create-staff --role catalog` 创建商品管理员，登录控制台新建商品、保存月付版本并上架。创建商品不会自动配置支付渠道或分配节点。上架、下架和替换会影响新购，操作前需核对服务容量和客户看到的月价。已有生效合同可以按原版续费。

迁移 `015_customer_email_factor.sql` 限制同一客户只能有一条生效中的邮箱验证配置。部署期间须先排空不能识别客户二次验证的旧副本，再开放该选项。已开启二次验证的客户需要邮箱收信才能登录。确认所有副本均能正常投递注册、登录与账户设置邮件。

迁移 `014_support_publications.sql` 保存公告、知识库和站内信正文、作者、撤回记录与客户已读回执。发布时间和截止时间按数据库 UTC 时间判断。为 `support` 角色分配权限时，请注意该角色可向所有客户发布公告和公开发布知识库。

迁移 `013_customer_operations.sql` 为账户增加资料版本、暂停截止时间和变更记录。通过 `edge-api create-staff --role customers` 分配独立客户管理员，已有员工权限保持不变。各副本每 10 秒检查一次到期暂停，每次最多恢复 100 个账户。恢复后必须重新登录。

迁移 `012_customer_security_mail.sql` 增加找回密码、改密提醒邮件队列和会话索引。各副本共用网站密钥，独立领取邮件并通过配置的 TLS 中继发送。找回码有效期 5 分钟，同一邮箱每个自然分钟最多申请一次，每个验证码最多试错 5 次。更换网站密钥会使旧验证码失效。队列只保存校验摘要，发送失败可由另一副本重试。中继接收后进程崩溃可能重复发信，验证码只能使用一次。可用 `SELECT purpose,state,COUNT(*) FROM customer_security_mail GROUP BY purpose,state` 监测积压和失败。

迁移 `011_proxy_grant_returns.sql` 记录代理额度归还凭据。先升级数据库和所有 EdgeAPI 副本，再更新代理进程，以免旧版 API 隔离额度归还批次。缺少凭据的历史预留额度会继续保留。

迁移 `010_cdn_geo_rules.sql` 保存 GeoDNS 配置、需要清理的服务商线路和配置代次。既有策略继续发布普通 A 和 AAAA 记录。

迁移 `009_proxy_lease_bindings.sql` 将代理连接租约绑定到已发布的入口、凭据代次、策略和配额。同步升级 EdgeAPI、EdgeNode 和 edge-proxy 后重新发布受限的代理配置，确认节点回执通过。旧租约保留到期，不能续期。

008 的 SQL 位于 `apps/api/internal/migrations/sql/008_payment_recovery.sql`，由 `edge-api migrate` 按顺序执行。它为账期和渠道支付号添加唯一约束，记录重试时间、退款提交时间和续费实际延长时长。`schema.sql` 仍是初始化基线。先备份并在隔离库验证升级。旧二进制启动时可能拒绝新版迁移记录，跨版本更新需要先安排兼容性演练或维护窗口。`upgrade.sh` 只回退应用版本，不回退数据库。

- 升级前核对已提交但没有渠道编号的退款、未决支付和历史续费。缺少实际延长时长的旧续费不允许直接发起退款。不要根据固定天数猜算旧账期，也不要为未知结果重开扣款。
- 新版代理拒绝只含策略 ID 的配置。先由新版控制面重新发布包含策略定义的签名快照，确认目标节点已收到，再切换代理进程。策略内容变化时受影响的旧连接会断开。
- 节点包包含管理进程及三个工作进程。BIRD 由主机提供，按启用模块配置 systemd 单元及权限。以下滚动更新步骤适用于兼容当前数据库和设备协议的版本。

1. 记录运行版本、数据库恢复点、两站健康状态、在线设备数和未完成任务。检查另一台能否独立承担负载。升级前核实新旧版本对同一数据库、节点协议和前端资源的兼容性。
2. 将新包解压到全新目录并校验，保留旧目录。先从两个网站的入口池摘除 A，等待在途请求完成，再用 `systemctl stop edge-api` 停止 A。设备长连接会断开并切换。服务为 HTTPS 和后台任务预留最多 15 秒退出时间，单元等待 25 秒。
3. A 停止后再将 `current` 原子切到新版本。若单元有变化，重新安装并执行 `systemctl daemon-reload`。启动 A，直连验证两个 `/readyz`、员工登录、已有会话、设备重连和一次新探测回执。恢复 A 的入口流量，再对 B 重复操作。
4. 若失败，保持该副本摘除，检查服务日志和数据库状态。仅在旧版本兼容当前数据库与凭据时切回旧目录并启动。不要直接回写旧数据库覆盖切换后的交易和撤销记录。

网站的构建资源带内容摘要。滚动切换时要保证入口仍能提供上一版资源，或在维护窗口同时切换静态站点。当前打包脚本只包含当次构建。对任何副本持续不就绪、证书临近失效、任务重试和设备频繁重连设置告警。

## CDN 明细归档与恢复

默认保留全部在线明细。运维人员可使用 `archive-cdn` 分批导出，默认窗口为 30 天（可调 2 至 36500 天），每轮至多 64 批（可调 1 至 512）。只有采样结束和接收时间都早于窗口的批次才符合条件。以服务账号在独立磁盘创建本人所有的绝对路径目录，权限 `0700`，归档文件权限 `0600`。不要把目录放在站点根目录下。容器需为这个一次性命令单独挂载可写的归档卷。

~~~bash
api=/opt/edge-api/current/edge-api
cfg=/etc/edge-api/server.json
dir=/srv/private/edge-cdn-archive
"$api" archive-cdn --config "$cfg" --output "$dir" --retention-days 30 --batch-limit 64
~~~

导出会落盘、复读并在数据库记录摘要，保留明细。按需重复执行至处理数为 0，记录批次编号，将文件加密备份到独立存储。核对备份可读并完成恢复演练后，才对同一目录显式执行清理。清理将检查文件摘要、库内摘要和逐条内容。异常会中止当前批次，之前已提交的批次仍有效。

~~~bash
"$api" archive-cdn --config "$cfg" --output "$dir" --retention-days 30 --batch-limit 64 --prune
~~~

恢复演练时，在隔离库使用归档文件名去掉 `.json` 得到的 32 位十六进制值作为 `BATCH_ID`。执行 `"$api" archive-cdn --config "$cfg" --output "$dir" --restore-batch "$BATCH_ID"`，比对原批次、序号和样本数量，确认小时汇总和计量总额没有变化。恢复与清理互斥。保留文件、数据库和对应密钥，三者分别纳入备份。

- 普通访问明细建议按排障需求设置在线和离线保留期，仅授权值班人员查阅。新日志、查询和导出对订阅路径脱敏，升级前写入的原始库和历史备份仍需限制访问。
- WAF 命中明细、事件和复核记录持续在线，由安全负责人按事件结案及适用的留存要求单独处置。归档不会删除这些证据。原始批次摘要、用量、额度凭证和账单继续在线，由财务与审计负责人按对账和争议期限管理。
- 建议监测数据库与归档卷可用空间、写入速率、最老未归档批次、节点待上传队列和归档失败。可在预计剩余空间不足七天、队列持续增长或校验失败时告警。按实际负载调整保留期和每轮批数。对入口、WAF、访问日志、错误日志和追踪做合成 `/s/` 请求检查，避免记录含令牌的 URI 和 Referer。

## 备份与恢复演练

业务库、迁移记录、应用密钥、设备 CA、站点域名配置和节点本地状态需要分别保护。数据库备份无法恢复遗失的主密钥。定期做完整备份并保留可重放的增量日志。记录准确的恢复位置，按业务要求实测可接受的数据损失和恢复时长。

以下演示无并发 DDL 的逻辑快照和异库导入。准备受保护的备份目录和两个权限为 `0600` 的客户端配置文件，分别指向原库和隔离的恢复实例，远程连接要验证服务端证书。恢复库 `edge_restore` 必须为空。不要将下面的命令用于覆盖业务库。

~~~bash
set -eu
umask 077
SNAPSHOT="$(mktemp /secure/backups/edge.XXXXXXXX.sql)"
mariadb-dump --defaults-file=/secure/source.cnf \
    --single-transaction --hex-blob --quick --no-tablespaces --skip-triggers \
    --skip-add-drop-table --skip-add-locks --skip-disable-keys edge_platform > "$SNAPSHOT"
sha256sum "$SNAPSHOT" > "$SNAPSHOT.sha256"
sha256sum -c "$SNAPSHOT.sha256"
mariadb --defaults-file=/secure/restore.cnf --binary-mode --database=edge_restore < "$SNAPSHOT"
~~~

- 恢复演练应在隔离网络进行。切换真实流量前，停止旧服务写入、隔离旧写库及其连接，确认不会产生双写。回放增量日志并核对撤销记录、结算、设备凭据、会话代次和待办任务。**仅恢复快照可能使备份之后被撤销的身份重新有效**。
- 恢复后使用原有密钥、设备 CA、域名和对应版本。保留恢复库内的迁移记录和集群标记。先启动一台隔离副本，检查已注销会话、已吊销机器、有效机器重连、重复提交和回执归属。核对后再恢复另一台和入口流量。超出可恢复范围时，先完成人工对账和凭据处置。
- 履约、自动续费和 CDN 任务会随服务启动。恢复演练应隔离真实支付、DNS 和 CA 的外部写入，核对恢复点之后的交易及授权变更。外部 CA 已受理而本地结果尚未持久化时，故障恢复可能需要再次下单。核对外部订单、DNS 挑战和证书版本，避免任务重复影响真实域名。

## 在源码仓库复验

在隔离的 Linux 测试环境安装构建依赖、Python 3.11.4+、OpenSSL 和 MariaDB 客户端。除 `database-restart-smoke` 和 `database-failover-smoke` 外，以下测试需通过 `TEST_DB_SOCKET` 连接专用 MariaDB 测试实例，使用有权限管理临时库和临时账号的本地 root。请勿连接业务实例。测试使用回环地址和临时 TLS 邮件中继。

| 命令 | 核验内容 |
| --- | --- |
| `make api-bundle-smoke` | 从包内解压、校验权限与清单、运行密钥脚本、加载模板、两份独立控制证书、两站和跨副本登录 |
| `make node-bundle-smoke` | 从包内解压、校验 EdgeNode 清单、权限、SHA256 和低权限 systemd 单元 |
| `make smtp-settings-smoke` | 无邮件文件启动、首次配置、TLS 认证和拒收、员工 MFA、跨副本刷新、旧版本冲突与重启 |
| `make key-rotation-smoke` | 两个真实副本执行 web、control 和重叠机器 CA 的 stage、观察校验、commit、热切换与 retire |
| `make replica-smoke` | 迁移、MFA、分页、幂等、强停副本、整套重启、设备重连和跨副本注销 |
| `make ingress-smoke` | 使用真实 HAProxy，验证前后端 TLS、Host 过滤、来源重写、轮流强停两个后端和数据库连接恢复。可设 `HAPROXY_BIN` |
| `make database-restart-smoke` | 使用独立的临时 MariaDB 服务和 TLS 账号，验证证书、受限账号备份恢复、只读、停机、重启及节点新回执。`MARIADB_BASEDIR` 默认 `/usr`，需包含 `bin/mariadb-install-db`、`sbin/mariadbd` 和系统表脚本，`localhost` 须解析为回环地址 |
| `make database-failover-smoke` | 两个临时 MariaDB 经 TLS 异步复制。冻结旧库写入、核对二进制日志位点、停旧库、切换测试入口、提升备库。核验可写但集群标记错误时拒绝连接，再验证两站会话、幂等、节点重连和新旧回执。依赖同上一项，未模拟随机宕机或自动选主 |
| `make node-restart-smoke` | 在回执入库前和入库后、确认前分别强停 EdgeNode 及其当前 API，核验重启后原始回执编号、执行代次和去重 |
| `make backup-smoke` | 验证流式备份、摘要、空库检查、并发恢复互斥和异常清理 |
| `make restore-smoke` | 用 `mariadb-dump` 实际导出再导入另一个库，核验快照时的注销、吊销状态、原设备身份和未决探测。可设 `MARIADB_DUMP_BIN` |
