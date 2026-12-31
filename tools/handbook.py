"""Create the offline design reader. All content is local, links to evidence are optional."""
import html
import json
from pathlib import Path
import re
import markdown
from markdown.extensions.toc import TocExtension, slugify_unicode

root = Path(__file__).resolve().parents[1]
pages = []
links = {}
def add(key, title, content, kind='设计', path=None):
    if path:
        links.setdefault(path, key)
    pages.append([key, title, content, kind, path])

arch = (root/'docs/architecture.md').read_text()
add('home', '架构总览', '''# EdgePlatform 技术手册

<div class="hero"><b>一个仓库，独立部署</b><p>一个客户项目可以同时使用订阅代理、账号密码代理和 CDN。BGP 仅限运营网络管理员。设备通过 EdgeNode 统一管理。AI 能力可选。</p></div>

<div class="metrics"><a href="#models"><strong>{{NUM_TABLES}}</strong>基线模型</a><a href="#models"><strong>{{NUM_FIELDS}}</strong>基线字段</a><a href="#http"><strong>{{NUM_HTTP}}</strong>接口操作</a><a href="#states"><strong>{{NUM_STATES}}</strong>状态图</a></div>

<div class="diagram"><div class="twocol"><b>EdgePortal · 客户域名</b><b>EdgeConsole · 员工域名</b></div><small>独立身份与会话 · HTTPS</small><b class="control">EdgeAPI 集群 · 业务与控制</b><small>设备主动建立双向 gRPC · mTLS</small><b class="agent">edge-node · 设备管理</b><div class="three"><b>BIRD + 内核 WG</b><b>edge-cdn · Rust</b><b>edge-proxy</b></div></div>

## 从哪里开始

- [部署 EdgeAPI 对等副本](#deployment)，了解证书、迁移、入口切换、备份和恢复。
- [查看 2026-12-29 全流程审查](#review-20261229)，了解已修复的问题、验收范围和下一步。
- [查看代理调用与性能对照](#proxy)。订阅只使用 sing-box，HTTP 与 SOCKS5 使用 Go 正向代理处理器。
- [阅读订阅交付抗风控与抗封锁设计](#sub-anti-detection)，了解按域名独立路径、多段/参数模板、差分 404 消除与边缘中继方案。
- [看 OpenFlare 全链路对照](#cdn-openflare)，核对现有差距、站点发布、计量和故障恢复。
- [构建和验证 CDN 开发版](#cdn-dev)，查看证书目录、命令和完整快照示例。
- [阅读 CDN 引擎设计](#cdn)，查看 Rust / Pingora 请求处理、缓存清理和对照测试。
- [规划骨干与区域入口](#fabric)，比较全互联、部分互联和双 RR，核对纯 Rust WAF 实测和 XDP 边界。
- [评审统一安全中心设计](#security)，查看 EdgeNode 主机防护、名单范围、OWASP CRS 和本地 DDoS 缓解方案。
- [查找基线模型](#models)和[后续增量迁移](#migrations)。选择业务域可查看字段类型、中文含义、约束和索引。
- [查接口与权限](#http)。支持按受众、动作、路径或权限搜索，并可展开请求响应结构。
- [查看工程规范](#standards)和[实施顺序](#build)。
- [启动本地开发版](#development)。已支持模拟付款、履约、财务查账、节点注册、完整 EdgeAPI 副本切换，以及 HTTP / SOCKS5 账号的本地发布和转发。''')
for section in re.split(r'(?m)^## (?=\d\d )', arch)[1:]:
    heading, content = section.split('\n', 1)
    add('ch'+heading[:2], heading, '# '+heading+'\n'+content, '业务与架构', 'docs/architecture.md')
for key,title,path in [
        ('review-20261229','2026-12-29 全流程审查','docs/review-2026-12-29.md'),
        ('review','2026-12-28 全流程审查','docs/review-2026-12-28.md'),
        ('development','本地运行与验收','docs/development.md'),
        ('deployment','EdgeAPI 对等副本部署','deploy/README.md'),
        ('docker','EdgeAPI 容器部署','deploy/docker/edge-api/README.md'),
        ('node-install','EdgeNode 安装与升级','deploy/edge-node.README.md'),
        ('updates','签名自动更新','deploy/updates.md'),
        ('live-routing','BuyVM 与 DartNode 联合验收','docs/live-routing-2026-12-29.md'),
        ('proxy','代理调用与性能','docs/spec/proxy.md'),
        ('sub-anti-detection','订阅交付抗风控与抗封锁设计','docs/spec/subscription-anti-detection.md'),
        ('cdn-dev','CDN 开发版运行手册','apps/cdn/README.md'),
        ('cdn-openflare','CDN 全链路与缺口','docs/spec/cdn-openflare.md'),
        ('cdn','Rust CDN 引擎设计','docs/spec/cdn.md'),
        ('fabric','边缘接入与区域 Anycast','docs/spec/fabric.md'),
        ('upgrade','升级与验收','docs/upgrade.md'),
        ('security-ops','安全中心部署与验收','deploy/security.md'),
        ('live-security','BuyVM 与 DartNode 安全功能真机验收','docs/live-security-2026-12-30.md'),
        ('security','统一安全中心执行状态与目标设计','docs/spec/security.md'),
        ('crs-regression','Rust CRS 离线回归','tools/crs/README.md'),
        ('xdp-regression','XDP 内核回归','apps/node/bpf/README.md'),
        ('standards','工程与事务规范','docs/spec/standards.md'),
        ('build','实施与验收','docs/spec/implementation.md')]:
    add(key,title,(root/path).read_text(),'开发规范',path)
add('http','接口与权限','# HTTP 接口与权限\n\n搜索“本地已实现”可筛选已开放操作，展开查看参数和响应定义。预留助手默认禁用。','开发规范')
graph=json.loads((root/'apps/api/internal/lifecycle/states.json').read_text())
states=['# 状态转换表','','空状态表示新建，未列为起点的目标是终态。实际写入还须核对授权、业务条件和版本。']
for t,edges in sorted(graph.items()):
    states+=['',f'## {t}','','| 起点 | 允许到达 |','| --- | --- |']
    for src,dst in edges.items():
        states.append('| '+(src or '创建')+' | '+', '.join(dst)+' |')
add('states','状态转换表','\n'.join(states),'开发规范')
for p in [root/'docs/models/README.md',*sorted((root/'docs/models').glob('[a-z]*.md'))]:
    md=p.read_text()
    add('models' if p.stem=='README' else 'm-'+p.stem,md.splitlines()[0][2:],md,'数据字典',str(p.relative_to(root)))
migrations = ['# 数据库增量迁移', '', '模型字典对应 v1 基线。以下 SQL 由配套版本的 `edge-api migrate` 执行。升级前请先查阅[部署手册](#deployment)。']
for file in sorted((root/'apps/api/internal/migrations/sql').glob('*.sql')):
    migrations.extend(['', '## ' + file.name, '', '~~~sql', file.read_text().rstrip(), '~~~'])
add('migrations', '数据库增量迁移', '\n'.join(migrations), '数据字典')
for file in sorted((root/'contracts/proto').glob('*.proto')):
    add('proto-'+file.stem,file.name,'# '+file.name+'\n\n~~~proto\n'+file.read_text()+'\n~~~','设备协议',str(file.relative_to(root)))
for file in ['apps/proxy/internal/engine/engine.go','contracts/policy/proxy.go','db/schema.sql','docs/reference/proxybench/results.csv','docs/reference/proxybench/run.sh']:
    key = 'proxy-policy' if file == 'contracts/policy/proxy.go' else Path(file).stem
    add(key,Path(file).name,'# '+Path(file).name+'\n\n~~~\n'+(root/file).read_text()+'\n~~~','附录',file)
chapters = {page[0] for page in pages}
if len(chapters) != len(pages):
    raise ValueError('duplicate handbook chapter ID')
parts=[]
nav=[]
last=''
for key,title,content,kind,path in pages:
    if last!=kind:
        nav.append('<small>'+kind+'</small>')
        last=kind
    nav.append(f'<a href="#{key}">{html.escape(title)}</a>')
    # Scope Markdown heading anchors to their chapter in the single-file reader.
    headings = TocExtension(slugify=lambda text, sep: key + '--' + slugify_unicode(text, sep))
    rendered=markdown.markdown(content,extensions=['tables','fenced_code',headings])
    if path:
        def rewrite(m):
            file, _, fragment = html.unescape(m[1]).partition('#')
            if not file and fragment in chapters:
                return m[0]
            target = (root/path).parent / file if file else root/path
            relative = target.resolve(strict=True).relative_to(root).as_posix()
            if relative in links:
                chapter = links[relative] if file else key
                anchor = chapter + ('--' + fragment if fragment else '')
                return 'href="#' + html.escape(anchor, quote=True) + '"'
            # Source files and directories in the development index are
            # available beside the generated handbook in the checkout.
            return 'href="../' + html.escape(relative, quote=True) + '"'
        rendered = ''.join(
            part if i % 2 == 1 else re.sub(r'href="((?!https?://)[^"]+)"', rewrite, part)
            for i, part in enumerate(re.split(r'(<pre\b[^>]*>.*?</pre>)', rendered, flags=re.DOTALL))
        )
    rendered=rendered.replace('<table>','<div class="table"><table>').replace('</table>','</table></div>')
    if key=='http':
        rendered+='''<div class="tools"><select id="role" aria-label="受众"><option value="">全部受众</option></select><input type="search" id="find" placeholder="搜索操作或权限" aria-label="搜索操作或权限"></div><p id="total" aria-live="polite"></p><div id="ops"></div>'''
    parts.append(f'<article hidden id="{key}">{rendered}</article>')
body = ''.join(parts)
missing = set(re.findall(r'href="#([^"]+)"',body)) - set(re.findall(r'\bid="([^"]+)"',body))
if missing:
    raise ValueError(f'unknown handbook anchors: {sorted(missing)}')
tpl=(root/'tools/handbook.html').read_text()
doc=json.loads((root/'contracts/http/openapi.json').read_text())
schema = (root/'db/schema.sql').read_text()
field_count = len(re.findall(r'^  [a-z]\w* ', schema, re.M))
counts = {
    '>{{NUM_TABLES}}</strong>': f">{schema.count('CREATE TABLE '):,}</strong>",
    '>{{NUM_FIELDS}}</strong>': f">{field_count:,}</strong>",
    '>{{NUM_HTTP}}</strong>': f">{sum(len(v) for v in doc['paths'].values()):,}</strong>",
    '>{{NUM_STATES}}</strong>': f">{len(graph):,}</strong>",
}
body = re.sub('|'.join(re.escape(k) for k in counts), lambda m: counts[m.group(0)], body)
tokens = {
    '{{NAV}}': ''.join(nav),
    '{{PAGES}}': body,
    '{{API}}': json.dumps(doc, ensure_ascii=False).replace('<', r'\u003c'),
}
s = re.sub(r'\{\{(?:NAV|PAGES|API)\}\}', lambda m: tokens[m.group(0)], tpl)
(root/'dist').mkdir(exist_ok=True)
(root/'dist/edge-platform.html').write_text(s)
print(len(pages),'pages')
