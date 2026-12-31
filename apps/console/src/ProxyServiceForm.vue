<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { proxyActions, proxyDNSName, proxyFeatures } from './proxy'

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: []; created: [id: string] }>()
const { busy, error, mutate } = proxyActions(() => props.csrf, () => emit('expired'))
const protocols = {
  vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks', shadowtls: 'ShadowTLS v3',
  hysteria: 'Hysteria', hysteria2: 'Hysteria2', tuic: 'TUIC', naive: 'NaiveProxy', anytls: 'AnyTLS', mieru: 'Mieru'
}
const securityNames: Record<string, string> = { tls: 'TLS', native: '协议原生', reality: 'Reality', none: '无 TLS（限本机）' }
const name = ref('')
const protocol = ref<keyof typeof protocols>('vless')
const minReady = ref(1)
const transport = ref('tcp')
const security = ref('tls')
const serverName = ref('')
const flow = ref('')
const path = ref('/')
const grpc = ref('')
const up = ref(20)
const down = ref(50)
const method = ref('2022-blake3-aes-128-gcm')
const congestion = ref('bbr')
const relay = ref('native')
const shadowServer = ref('')
const ech = ref('')
const skew = ref<number | ''>('')
const zeroRTT = ref(false)
const acceleration = ref('')
const padding = ref(false)
const brutal = ref(false)
const brutalUp = ref(20)
const brutalDown = ref(50)
const mieruMux = ref('')
const trafficPattern = ref('')
const salamander = ref(false)
const masquerade = ref('')
const status = ref(200)
const contentType = ref('text/html; charset=utf-8')
const content = ref('')
const directory = ref('')
const target = ref('')
const contentBytes = computed(() => new TextEncoder().encode(content.value).length)
let template = crypto.randomUUID().replaceAll('-', '')
const native = computed(() => ['shadowsocks', 'shadowtls', 'mieru'].includes(protocol.value))
const transports = computed(() => {
  if (['shadowsocks', 'mieru'].includes(protocol.value)) return ['tcp', 'udp']
  if (['hysteria', 'hysteria2', 'tuic'].includes(protocol.value)) return ['quic']
  if (protocol.value === 'naive') return ['tcp', 'quic']
  if (['shadowtls', 'anytls'].includes(protocol.value)) return ['tcp']
  return ['tcp', 'ws', 'grpc', 'http', 'httpupgrade']
})
const securities = computed(() => {
  if (native.value) return ['native']
  const valid = ['tls']
  if (['vless', 'trojan'].includes(protocol.value) && ['tcp', 'grpc', 'http'].includes(transport.value)) valid.push('reality')
  if (protocol.value === 'vless' || protocol.value === 'vmess') valid.push('none')
  return valid
})
const vision = computed(() => protocol.value === 'vless' && security.value !== 'none' && transport.value === 'tcp')
const canMux = computed(() => !flow.value && !['udp', 'quic'].includes(transport.value) &&
  ['vless', 'vmess', 'trojan', 'shadowsocks', 'shadowtls'].includes(protocol.value))
const canBrutal = computed(() => canMux.value && transport.value === 'tcp')
const canKernel = computed(() => !flow.value && security.value === 'tls' && transport.value === 'tcp' &&
  ['vless', 'vmess', 'trojan', 'anytls'].includes(protocol.value))
watch(protocol, () => {
  transport.value = transports.value[0]
  security.value = native.value ? 'native' : 'tls'
  flow.value = serverName.value = grpc.value = shadowServer.value = ech.value = masquerade.value = mieruMux.value = trafficPattern.value = ''
  path.value = '/'
  congestion.value = 'bbr'
  relay.value = 'native'
  zeroRTT.value = salamander.value = false
  skew.value = ''
})
watch(securities, values => { if (!values.includes(security.value)) security.value = values[0] })
watch(vision, valid => { if (!valid) flow.value = '' })
watch(canBrutal, valid => { if (!valid) brutal.value = false })
watch(security, () => {
  serverName.value = ech.value = ''
  skew.value = ''
})
watch([protocol, transport, security, flow], () => {
  acceleration.value = ''
  error.value = ''
})
watch(acceleration, () => { padding.value = brutal.value = false })
watch(masquerade, () => {
  content.value = directory.value = target.value = ''
  status.value = 200
  contentType.value = 'text/html; charset=utf-8'
})

// Build only the options used by the visible protocol and transport.
const clientOptions = computed(() => {
  const options: Record<string, string | number | boolean> = {}
  if (['reality', 'tls'].includes(security.value) && serverName.value) options.server_name = serverName.value
  if (security.value === 'tls' && ech.value) options.ech_public_name = ech.value
  if (security.value === 'reality' && skew.value !== '') options.reality_max_time_difference = skew.value + 's'
  if (transport.value === 'ws') options.ws_path = path.value
  if (transport.value === 'grpc') options.grpc_service = grpc.value
  if (['http', 'httpupgrade'].includes(transport.value)) options.http_path = path.value
  if (['shadowsocks', 'shadowtls'].includes(protocol.value)) options.method = method.value
  if (protocol.value === 'shadowtls') options.shadowtls_handshake_server = shadowServer.value
  if (protocol.value === 'hysteria') {
    options.up_mbps = up.value
    options.down_mbps = down.value
  }
  if (protocol.value === 'hysteria2') {
    if (salamander.value) options.obfs = 'salamander'
    if (masquerade.value) options.masquerade_type = masquerade.value
    if (masquerade.value === 'file') options.masquerade_directory = directory.value
    if (masquerade.value === 'proxy') options.masquerade_url = target.value
    if (masquerade.value === 'string') {
      options.masquerade_status = status.value
      options.masquerade_content_type = contentType.value
      if (content.value) options.masquerade_content = content.value
    }
  }
  if (protocol.value === 'naive' && transport.value === 'quic') options.congestion_control = congestion.value
  if (protocol.value === 'tuic') {
    options.congestion_control = congestion.value
    if (relay.value === 'stream') options.udp_over_stream = true
    else options.udp_relay_mode = relay.value
    if (zeroRTT.value) options.zero_rtt_handshake = true
  }
  if (canMux.value && acceleration.value === 'smux') {
    options.multiplex_enabled = true
    if (padding.value) options.multiplex_padding = true
    if (canBrutal.value && brutal.value) {
      options.brutal_enabled = true
      options.brutal_up_mbps = brutalUp.value
      options.brutal_down_mbps = brutalDown.value
    }
  }
  if (protocol.value === 'mieru') {
    if (mieruMux.value) options.multiplexing = mieruMux.value
    if (trafficPattern.value) options.traffic_pattern = trafficPattern.value
  }
  if (canKernel.value) {
    if (['tx', 'both'].includes(acceleration.value)) options.kernel_tx = true
    if (['rx', 'both'].includes(acceleration.value)) options.kernel_rx = true
  }
  return options
})

function validProxyURL(value: string) {
  const match = /^https:\/\/([a-zA-Z0-9.-]+)(?::443)?(?:\/[^?#\\\s]*)?$/i.exec(value)
  if (!match || !proxyDNSName(match[1])) return false
  try {
    return !/[\\\p{Cc}]/u.test(decodeURIComponent(value))
  } catch {
    return false
  }
}

const invalid = computed(() => {
  if (security.value === 'reality' && serverName.value && !proxyDNSName(serverName.value)) return 'Reality 握手主机请填写公网域名。'
  if (security.value === 'tls' && ech.value && (!proxyDNSName(ech.value) || serverName.value && !proxyDNSName(serverName.value))) {
    return '启用 ECH 时，公共名称和服务器名称都需要使用公网域名。'
  }
  if (protocol.value === 'shadowtls' && shadowServer.value && !proxyDNSName(shadowServer.value)) return 'ShadowTLS 握手主机请填写公网域名。'
  if (protocol.value === 'hysteria2') {
    if (masquerade.value === 'string') {
      if (contentBytes.value > 4096) return '响应正文超过 4096 字节，请缩短内容。'
      if (/\p{Cc}/u.test(content.value.replace(/[\r\n\t]/g, ''))) return '响应正文包含不支持的控制字符。'
      if (contentType.value && !/^[!-~]+\/[!-~]+(?:;[ -~]*)?$/.test(contentType.value)) return '请填写有效的 Content-Type，如 text/plain。'
    }
    if (masquerade.value === 'proxy' && target.value) {
      if (!validProxyURL(target.value)) return '请使用公网域名的 HTTPS 地址，只允许 443 端口，可带路径。'
      if (new TextEncoder().encode(target.value).length > 1024) return 'HTTPS 地址不能超过 1024 字节。'
    }
  }
  return ''
})

function submit() {
  if (invalid.value) return
  void mutate({ method: 'POST', path: '/services', body: {
    name: name.value, protocol: protocol.value, template_id: template, min_ready: minReady.value,
    link_transport: transport.value, security_mode: security.value, client_options: clientOptions.value,
    flow_key: vision.value && flow.value ? flow.value : undefined
  } }, async result => {
    name.value = ''
    template = crypto.randomUUID().replaceAll('-', '')
    emit('created', result.resource_id)
  })
}
</script>

<template>
  <section class="panel" aria-label="协议服务">
    <h2>1 · 协议服务</h2>
    <p class="muted">同一服务的入口达到最少就绪节点数后，授权客户才能下载该服务。每台节点只计一次。</p>
    <form @submit.prevent="submit">
      <fieldset :disabled="busy" class="fields">
        <label>服务名称<input v-model.trim="name" required maxlength="96" placeholder="如 美西主线"/></label>
        <label>订阅协议<select v-model="protocol">
          <option v-for="(label, key) in protocols" :key="key" :value="key">{{ label }}</option>
        </select></label>
        <label>传输方式<select v-model="transport">
          <option v-for="item in transports" :key="item" :value="item">{{ item.toUpperCase() }}</option>
        </select></label>
        <label>安全模式<select v-model="security">
          <option v-for="item in securities" :key="item" :value="item">{{ securityNames[item] }}</option>
        </select></label>
        <label v-if="security === 'tls' || security === 'reality'">服务器名称（SNI）
          <input v-model.trim="serverName" maxlength="253" :required="security === 'reality'"
            :placeholder="security === 'tls' ? '留空沿用入口主机' : '填写握手域名'"/>
        </label>
        <label v-if="vision">流控<select v-model="flow"><option value="">默认</option><option>xtls-rprx-vision</option></select></label>
        <label v-if="['ws', 'http', 'httpupgrade'].includes(transport)">请求路径<input required maxlength="256" pattern="/.*" v-model.trim="path"/></label>
        <label v-if="transport === 'grpc'">gRPC 服务名<input required v-model.trim="grpc" maxlength="128"/></label>
        <label v-if="protocol === 'shadowsocks' || protocol === 'shadowtls'">加密方式<select v-model="method">
          <option v-for="m in ['2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','aes-128-gcm','aes-256-gcm','chacha20-ietf-poly1305']" :key="m">{{ m }}</option>
        </select></label>
        <label v-if="protocol === 'shadowtls'">ShadowTLS 握手主机<input v-model.trim="shadowServer" required maxlength="253" placeholder="www.example.com"/></label>
        <p v-if="protocol === 'shadowtls'" class="full muted">ShadowTLS v3 使用 TCP 443 连接握手主机，内层使用 Shadowsocks。无需节点证书。</p>
        <template v-if="protocol === 'hysteria'">
          <label>上行（Mbps）<input type="number" min="1" max="1000000" required v-model.number="up"/></label>
          <label>下行（Mbps）<input type="number" min="1" max="1000000" required v-model.number="down"/></label>
        </template>
        <template v-if="protocol === 'tuic'">
          <label>拥塞控制<select v-model="congestion"><option>bbr</option><option>cubic</option><option>new_reno</option></select></label>
          <label>UDP 转发<select v-model="relay">
            <option value="native">native</option><option value="quic">quic</option><option value="stream">UDP over Stream</option>
          </select></label>
        </template>
        <template v-if="protocol === 'naive' && transport === 'quic'">
          <label>HTTP/3 拥塞控制<select v-model="congestion">
            <option>bbr</option><option value="bbr2">bbr2（客户端）</option><option>cubic</option><option>reno</option>
          </select></label>
          <p v-if="congestion === 'bbr2'" class="full muted">客户端使用 bbr2，服务端使用 bbr。</p>
        </template>
        <details v-if="security === 'tls' || security === 'reality' || canMux || protocol === 'mieru'" class="full">
          <summary>高级选项<span>{{ proxyFeatures(clientOptions) }}</span></summary>
          <div class="fields">
            <label v-if="security === 'tls'" class="full">ECH 公共域名
              <input v-model.trim="ech" maxlength="253" placeholder="留空关闭 ECH"/>
            </label>
            <p v-if="ech" class="full muted">系统自动生成 ECH 密钥。服务器名称留空时，请用域名登记入口。</p>
            <label v-if="security === 'reality'" class="full">Reality 最大时钟偏差（秒）
              <input v-model.number="skew" type="number" min="1" max="300" placeholder="1–300，留空使用默认值"/>
            </label>
            <template v-if="protocol === 'hysteria2'">
              <label class="check full"><input type="checkbox" v-model="salamander"/>Salamander 混淆</label>
              <p v-if="salamander" class="full muted">启用混淆后，标准 HTTP/3 客户端无法访问回落站点。</p>
              <label class="full">HTTP/3 回落方式<select v-model="masquerade">
                <option value="">关闭</option><option value="string">自定义响应</option>
                <option value="file">静态站点</option><option value="proxy">反向代理</option>
              </select></label>
              <template v-if="masquerade === 'string'">
                <label>HTTP 状态码<input v-model.number="status" type="number" min="200" max="599" required/></label>
                <label>Content-Type<input v-model.trim="contentType" required maxlength="128"/></label>
                <label class="full">响应正文<textarea v-model="content" rows="4" maxlength="4096" spellcheck="false"/></label>
                <p class="full muted">{{ contentBytes }} / 4096 字节</p>
              </template>
              <template v-if="masquerade === 'file'">
                <label class="full">站点目录名<input v-model.trim="directory" maxlength="64" pattern="[a-zA-Z0-9_\-]{1,64}" required placeholder="如 public"/></label>
                <p class="full muted">请先在节点代理状态目录的 <code>masquerade/</code> 下准备同名子目录。仅允许字母、数字、下划线和连字符。</p>
              </template>
              <label v-if="masquerade === 'proxy'" class="full">HTTPS 站点地址
                <input v-model.trim="target" type="url" maxlength="1024" required placeholder="https://www.example.com/"/>
              </label>
            </template>
            <template v-if="protocol === 'tuic'">
              <label class="check full"><input type="checkbox" v-model="zeroRTT"/>启用 0-RTT 握手</label>
              <p v-if="zeroRTT" class="full muted">早期数据可能被重放。请确认应用能安全处理重复请求。</p>
            </template>
            <label v-if="canKernel || canMux" class="full">传输优化<select v-model="acceleration">
              <option value="">关闭</option>
              <option v-if="canMux" value="smux">smux 多路复用</option>
              <template v-if="canKernel">
                <option value="tx">kTLS 发送</option><option value="rx">kTLS 接收</option><option value="both">kTLS 双向</option>
              </template>
            </select></label>
            <p v-if="flow" class="full muted">启用 Vision 后，无法同时使用 kTLS 或多路复用。</p>
            <p v-if="canKernel && acceleration && acceleration !== 'smux'" class="full muted">节点的 Linux 内核需支持 kTLS。</p>
            <template v-if="protocol === 'mieru'">
              <label>Mieru 多路复用<select v-model="mieruMux">
                <option value="">默认</option>
                <option value="MULTIPLEXING_OFF">关闭</option>
                <option value="MULTIPLEXING_LOW">低</option>
                <option value="MULTIPLEXING_MIDDLE">中</option>
                <option value="MULTIPLEXING_HIGH">高</option>
              </select></label>
              <label class="full">Traffic Pattern（Base64）
                <input v-model.trim="trafficPattern" maxlength="256" placeholder="可选，留空使用默认流量模式"/>
              </label>
            </template>
            <template v-if="canMux && acceleration === 'smux'">
              <label class="check"><input type="checkbox" v-model="padding"/>启用填充</label>
              <label v-if="canBrutal" class="check"><input type="checkbox" v-model="brutal"/>TCP Brutal</label>
              <template v-if="canBrutal && brutal">
                <p class="full muted">节点需加载 tcp-brutal 内核模块。速率按客户端方向填写。</p>
                <label>上行（Mbps）<input v-model.number="brutalUp" type="number" min="1" max="1000000" required/></label>
                <label>下行（Mbps）<input v-model.number="brutalDown" type="number" min="1" max="1000000" required/></label>
              </template>
            </template>
          </div>
        </details>
        <label>最少就绪节点数<input v-model.number="minReady" type="number" min="1" max="4294967295" required/></label>
        <button :disabled="!name || !!invalid">创建服务</button>
      </fieldset>
      <p class="error" role="alert" v-if="invalid || error">{{ invalid || error }}</p>
    </form>
  </section>
</template>

<style scoped>
.fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin: 18px 0 0; padding: 0; border: 0; min-width: 0; align-items: end; }
label, .full { min-width: 0; }
.full { grid-column: 1 / -1; }
input[type=number] { width: 100%; }
input[type=checkbox] { width: 18px; min-height: 18px; margin: 0; accent-color: var(--accent); }
.check { display: flex; gap: 8px; cursor: pointer; align-items: center; }
.fields p { margin-top: 0; }
details { border-block: 1px solid var(--rule); padding-block: 12px; }
summary { cursor: pointer; color: var(--accent); font-weight: 600; }
summary span { margin-inline-start: 10px; font-weight: 400; color: var(--muted); font-size: 13px; }
textarea { width: 100%; resize: vertical; padding: 10px; border: 1px solid var(--input); border-radius: 8px; color: var(--ink); font: 14px/1.5 monospace; }
@media (max-width: 560px) { .fields { grid-template-columns: minmax(0, 1fr); } }
</style>
