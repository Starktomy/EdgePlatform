<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { proxyActions } from './proxy'

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: []; created: [id: string] }>()
const { busy, error, mutate } = proxyActions(() => props.csrf, () => emit('expired'))
const protocols = {
  vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks',
  hysteria: 'Hysteria', hysteria2: 'Hysteria2', tuic: 'TUIC', naive: 'Naive', anytls: 'AnyTLS', mieru: 'Mieru'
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
let template = crypto.randomUUID().replaceAll('-', '')
const native = computed(() => ['shadowsocks', 'mieru'].includes(protocol.value))
const transports = computed(() => {
  if (native.value) return ['tcp', 'udp']
  if (['hysteria', 'hysteria2', 'tuic'].includes(protocol.value)) return ['quic']
  if (['naive', 'anytls'].includes(protocol.value)) return ['tcp']
  return ['tcp', 'ws', 'grpc', 'http', 'httpupgrade']
})
const securities = computed(() => {
  if (native.value) return ['native']
  const valid = ['tls']
  if (protocol.value === 'vless' && transport.value === 'tcp') valid.push('reality')
  if (protocol.value === 'vless' || protocol.value === 'vmess') valid.push('none')
  return valid
})
const vision = computed(() => protocol.value === 'vless' && security.value === 'tls' && transport.value === 'tcp')
watch(protocol, () => {
  transport.value = transports.value[0]
  security.value = native.value ? 'native' : 'tls'
  flow.value = serverName.value = grpc.value = ''
  path.value = '/'
})
watch(securities, values => { if (!values.includes(security.value)) security.value = values[0] })
watch(vision, valid => { if (!valid) flow.value = '' })

function submit() {
  const options: Record<string, string | number> = {}
  if (['reality', 'tls'].includes(security.value) && serverName.value) options.server_name = serverName.value
  if (transport.value === 'ws') options.ws_path = path.value
  if (transport.value === 'grpc') options.grpc_service = grpc.value
  if (['http', 'httpupgrade'].includes(transport.value)) options.http_path = path.value
  if (protocol.value === 'shadowsocks') options.method = method.value
  if (protocol.value === 'hysteria') {
    options.up_mbps = up.value
    options.down_mbps = down.value
  }
  if (protocol.value === 'tuic') {
    options.congestion_control = congestion.value
    options.udp_relay_mode = relay.value
  }
  void mutate({ method: 'POST', path: '/services', body: {
    name: name.value, protocol: protocol.value, template_id: template, min_ready: minReady.value,
    link_transport: transport.value, security_mode: security.value, client_options: options,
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
      <fieldset :disabled="busy">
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
            :placeholder="security === 'tls' ? '留空沿用入口主机' : '填写握手主机'"/>
        </label>
        <label v-if="vision">流控<select v-model="flow"><option value="">默认</option><option>xtls-rprx-vision</option></select></label>
        <label v-if="['ws', 'http', 'httpupgrade'].includes(transport)">请求路径<input required maxlength="256" pattern="/.*" v-model.trim="path"/></label>
        <label v-if="transport === 'grpc'">gRPC 服务名<input required v-model.trim="grpc" maxlength="128"/></label>
        <label v-if="protocol === 'shadowsocks'">加密方式<select v-model="method">
          <option v-for="m in ['2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','aes-128-gcm','aes-256-gcm','chacha20-ietf-poly1305']" :key="m">{{ m }}</option>
        </select></label>
        <template v-if="protocol === 'hysteria'">
          <label>上行（Mbps）<input type="number" min="1" max="1000000" required v-model.number="up"/></label>
          <label>下行（Mbps）<input type="number" min="1" max="1000000" required v-model.number="down"/></label>
        </template>
        <template v-if="protocol === 'tuic'">
          <label>拥塞控制<select v-model="congestion"><option>bbr</option><option>cubic</option><option>new_reno</option></select></label>
          <label>UDP 转发<select v-model="relay"><option>native</option><option>quic</option></select></label>
        </template>
        <label>最少就绪节点数<input v-model.number="minReady" type="number" min="1" max="4294967295" required/></label>
        <button :disabled="!name">创建服务</button>
      </fieldset>
      <p class="error" role="alert" v-if="error">{{ error }}</p>
    </form>
  </section>
</template>

<style scoped>
fieldset { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin: 18px 0 0; padding: 0; border: 0; min-width: 0; align-items: end; }
label { min-width: 0; }
input[type=number] { width: 100%; }
@media (max-width: 560px) { fieldset { grid-template-columns: minmax(0, 1fr); } }
</style>
