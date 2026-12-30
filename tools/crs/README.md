# Rust CRS 离线回归

使用独立的 Rust 测试程序对照 [zentinel-modsec 上游用例](https://github.com/zentinelproxy/zentinel-modsec/blob/f240a18a20decdf01174439dbaddce8f7a0201a7/tests/crs_conformance.rs)。它没有节点部署、请求监听、HTTP 客户端或原始载荷输出。默认使用固定 CRS 4.25.3 LTS 测试数据，与 Rust CDN 采用同一引擎版本。

在 Linux 上使用 Rust 1.94.1、Git 和 sha256sum。从仓库根目录执行以下命令。首次运行需要下载固定版本的公开测试数据和构建依赖。

~~~sh
cargo test --manifest-path tools/crs/Cargo.toml --locked --release
tools/crs/run.sh report lts
tools/crs/run.sh report 4.32.0
tools/crs/run.sh report upstream
tools/crs/run.sh check lts
~~~

`report` 输出 JSON 统计。读取、编译或解析失败直接报错。最后一条 `check` 还要求规则 ID 全部匹配，缺少断言、编码请求、其他未验证断言和阶段运行错误均导致失败。完整性检查针对固定离线语料。单独调用二进制时仅使用可信的本地测试目录，规则配置具有读取本地数据文件的能力。

| 测试输入 | 原脚本 .yaml 通过 / 执行 | 加入响应后的 .yaml | 含 .yml 的通过 / 执行 | 失败 | 跳过 | 含其他未验证断言的阶段 |
| --- | --- | --- | --- | --- | --- | --- |
| 4.25.3 LTS | 4926 / 5046 | 5005 / 5046 | 5007 / 5048 | 41 | 129 | 17 |
| 4.32.0 | 5252 / 5390 | 5341 / 5390 | 5344 / 5393 | 49 | 129 | 16 |
| 引擎 CI 固定提交 | 5064 / 5184 | 5147 / 5184 | 5150 / 5187 | 37 | 76 | 13 |

上表为 Linux amd64 本地测试。每个输入都有一个仅含注释的空文件，单独统计。分母为比较了日志规则 ID 的阶段数，包含只验证部分断言的阶段。例外和负向断言同样参与比较。跳过数不进分母。LTS 共 5177 个阶段，其中 10 个编码请求、119 个没有规则 ID 断言，另有 17 个在 ID 之外还需验证其他输出。

[官方测试后端](https://github.com/coreruleset/albedo/blob/3f7d0238b32d1f98059f5c70e0ffcafad514952c/server/server.go)提供响应反射。此工具在内存里模拟当前语料需要的静态响应，对 RESPONSE 组运行第三、四阶段，再完成日志阶段。并未改写规则、预期结果或引擎代码。上表衡量测试适配的改进。HTTP 线上协议解析、动态后端行为、状态码和日志正则断言、真实拦截、缓存路径、Pingora 连接器、arm64 性能和业务误报仍须独立验收。不得将本工具的 PL4 检测配置部署到业务站点。


## 重建内嵌规则包

使用 `python3 tools/crs/pack.py /path/to/coreruleset /path/to/zentinel-modsec`。脚本只读取 [OWASP CRS 4.25.3](https://github.com/coreruleset/coreruleset/tree/4e35c7cbd92487a2c98d5dda0ed8178965f24775) 和 [zentinel-modsec](https://github.com/zentinelproxy/zentinel-modsec/tree/f240a18a20decdf01174439dbaddce8f7a0201a7) 的固定 Git 对象。包内保留上游版权声明、[Apache 2.0 许可](../../apps/cdn/crs/LICENSE)、配置样例、27 个规则文件、21 个数据文件及引擎的 Unicode 映射。重建后核对 `git diff -- apps/cdn/crs`，执行 `make cdn-check` 和隔离的 `make cdn-smoke`。回归程序仅对比测试中可支持的规则 ID 断言，差异与跳过项仍须审查。
