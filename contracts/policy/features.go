package policy

// MaxWorkerFeatures bounds one worker's telemetry, including public egress
// capabilities and all subscription protocols shipped in the same binary.
const MaxWorkerFeatures = 32

// ProxyProtocolsV1 lists the wire names admitted by the singbox_v1 capability.
// A worker advertises only the handlers actually registered in its build.
func ProxyProtocolsV1() []string {
	return []string{"anytls", "hysteria", "hysteria2", "mieru", "naive", "shadowsocks", "shadowtls", "trojan", "tuic", "vless", "vmess"}
}
