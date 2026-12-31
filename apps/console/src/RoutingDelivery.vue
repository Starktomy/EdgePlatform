<script lang="ts">
export type Delivery = {
  authorization_id: string; prefix: string; address: string; mode: 'dummy' | 'interface' | 'forward' | 'existing'
  probe_port?: number; anycast_group?: string; device?: string; mask_bits?: number; next_hop?: string; backend_machine_id?: string
}
</script>

<script setup lang="ts">
import { computed } from 'vue'
import { localTime } from '../../../packages/ui/format'

const props = defineProps<{
  grants: { id: string; prefix: string; max_len: number; origin_asn: number; expires_at: string }[]
  machines: { id: string; name: string }[]
  selected: string; asn: number; busy: boolean
}>()
const addresses = defineModel<Delivery[]>({required: true})
const grants = computed(() => props.grants.filter(g => g.origin_asn === props.asn && Date.parse(g.expires_at) > Date.now()))
function choose(item: Delivery) {
  item.prefix = grants.value.find(g => g.id === item.authorization_id)?.prefix || ''
}
function changeMode(item: Delivery) {
  delete item.device
  delete item.next_hop
  delete item.backend_machine_id
  delete item.mask_bits
}
function add() {
  const grant = grants.value[0]
  addresses.value.push({authorization_id: grant?.id || '', prefix: grant?.prefix || '', mode: 'dummy', address: '', probe_port: 443})
}
</script>

<template>
  <section class="delivery" aria-label="主机网络">
    <div class="row between">
      <h3>业务 IP 与网卡</h3>
      <button type="button" class="quiet" :disabled="busy || addresses.length >= 64 || !grants.length" @click="add">分配业务 IP</button>
    </div>
    <p v-if="!grants.length" class="muted">当前 ASN 没有可用的前缀授权。仅配置业务隧道可留空。</p>
    <p class="muted">提交完整网络快照，未保留的受管地址与隧道将会移除。仅宣告汇总时无需逐个填写业务 IP。新地址可以先分配，服务就绪后再添加 BGP 宣告。</p>
    <fieldset v-for="(item, i) in addresses" :key="i" :disabled="busy">
      <legend>业务地址 {{ i + 1 }}</legend>
      <div class="fields">
        <label>授权前缀<select v-model="item.authorization_id" required @change="choose(item)">
          <option value="" disabled>选择有效授权</option>
          <option v-for="g in grants" :key="g.id" :value="g.id">{{ g.prefix }} · 最长 /{{ g.max_len }} · {{ localTime(g.expires_at) }} 到期</option>
        </select></label>
        <label>交付前缀<input v-model.trim="item.prefix" required placeholder="与宣告一致"/></label>
        <label>业务 IP<input v-model.trim="item.address" required placeholder="授权范围内的公网地址"/></label>
        <label>交付方式<select v-model="item.mode" @change="changeMode(item)">
          <option value="dummy">自动绑定 · edgevip0</option><option value="interface">绑定指定网卡</option>
          <option value="existing">仅验证已有地址</option><option value="forward">网关转发</option>
        </select></label>
        <label v-if="item.mode === 'interface' || item.mode === 'forward'">网卡名称<input v-model.trim="item.device" required maxlength="15" placeholder="例如 eth1"/></label>
        <label v-if="item.mode === 'interface'">掩码长度<input v-model.number="item.mask_bits" type="number" min="1" max="128" required/></label>
        <template v-if="item.mode === 'forward'">
          <label>已承载的后端机器<select v-model="item.backend_machine_id" required>
            <option v-for="m in machines.filter(m => m.id !== selected)" :key="m.id" :value="m.id">{{ m.name }}</option>
          </select></label>
          <label>内网下一跳<input v-model.trim="item.next_hop" required placeholder="同地址族的直连私网 IP"/></label>
        </template>
        <label>TCP 探测端口<input v-model.number="item.probe_port" type="number" required :min="item.mode === 'forward' ? 1 : 0" max="65535"/></label>
        <label>Anycast 入口组<input v-model.trim="item.anycast_group" maxlength="48" placeholder="留空为单播"/></label>
      </div>
      <div class="row between">
        <small>已宣告地址须通过 TCP 探测。未宣告的预置地址可填 0。Anycast 各宣告点需使用同一组名。</small>
        <button type="button" class="quiet" @click="addresses.splice(i, 1)">移除地址</button>
      </div>
    </fieldset>
  </section>
</template>

<style scoped>
.delivery { margin: 12px 0; padding-top: 14px; border-top: 1px solid var(--rule); }
h3 { font-size: 15px; margin: 0; }
fieldset { min-width: 0; border: 1px solid var(--rule); padding: 14px; border-radius: 7px; margin: 12px 0; }
legend, small { color: var(--muted); }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(205px, 100%), 1fr)); gap: 12px; margin: 4px 0 14px; }
label, input, select { min-width: 0; }
</style>
