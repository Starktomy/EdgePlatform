package provision

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"edge.local/platform/apps/api/internal/subscription"
	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/proxyidentity"
	"google.golang.org/protobuf/proto"
)

func TestCompilerCoversAllSubscriptionProtocols(t *testing.T) {
	f := newProvisionFixture(t)
	policyID, egressPoolID, egressID := testOpaqueHex(t), testOpaqueHex(t), testOpaqueHex(t)
	f.exec(`INSERT INTO proxy_policies(id,principal_id,revision,protocols,sources,destinations,max_sessions,max_devices,rate_bps)
 VALUES(UNHEX(?),UNHEX(?),1,'[]','[]','[]',4,2,1000000)`, policyID, f.principal)
	f.exec(`INSERT INTO egress_pools(id,region,name,exclusive_ip) VALUES(UNHEX(?),'local',?,FALSE)`, egressPoolID, "shared-"+egressPoolID[:8])
	f.exec(`INSERT INTO egress_addresses(id,pool_id,machine_id,ip,state) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),X'C000020A','available')`,
		egressID, egressPoolID, f.machine)
	type profile struct {
		protocol, transport, security, flow string
		options                             string
	}
	profiles := []profile{
		{"vless", "tcp", "reality", "xtls-rprx-vision", `{"server_name":"reality.example.test","reality_max_time_difference":"30s"}`},
		{"vmess", "ws", "tls", "", `{"server_name":"vmess.example.test","ws_path":"/vmess","security":"auto","alter_id":0}`},
		{"trojan", "grpc", "reality", "", `{"server_name":"trojan.example.test","grpc_service":"grpc-service"}`},
		{"shadowsocks", "tcp", "native", "", `{"method":"2022-blake3-aes-256-gcm","multiplex_enabled":true,"multiplex_padding":true,"brutal_enabled":true,"brutal_up_mbps":25,"brutal_down_mbps":100}`},
		{"shadowtls", "tcp", "native", "", `{"shadowtls_handshake_server":"cdn.example.test"}`},
		{"hysteria", "quic", "tls", "", `{"server_name":"hysteria.example.test","up_mbps":20,"down_mbps":50,"obfs":"salamander"}`},
		{"hysteria2", "quic", "tls", "", `{"server_name":"hysteria2.example.test","ech_public_name":"public.example.test","obfs":"salamander","masquerade_type":"string","masquerade_status":200,"masquerade_content_type":"text/plain","masquerade_content":"worker-only"}`},
		{"tuic", "quic", "tls", "", `{"server_name":"tuic.example.test","congestion_control":"bbr","zero_rtt_handshake":true,"udp_over_stream":true}`},
		{"naive", "quic", "tls", "", `{"server_name":"naive.example.test","congestion_control":"bbr2"}`},
		{"anytls", "tcp", "tls", "", `{"server_name":"anytls.example.test","kernel_tx":true,"kernel_rx":true}`},
		{"mieru", "udp", "native", "", `{"traffic_pattern":"CAE=","multiplexing":"MULTIPLEXING_LOW"}`},
	}
	var endpointIDs []string
	serviceIDs := make(map[string]string)
	for i, item := range profiles {
		service, err := f.svc.CreateService(f.ctx, f.staff, "service-"+item.protocol, CreateServiceInput{
			Name: "matrix-" + item.protocol, Protocol: item.protocol, MinReady: 1,
			TemplateID: testOpaqueHex(t), LinkTransport: item.transport, SecurityMode: item.security,
			FlowKey: item.flow, ClientOptions: json.RawMessage(item.options),
		})
		if err != nil {
			t.Fatalf("%s service: %v", item.protocol, err)
		}
		serviceIDs[item.protocol] = service.ID
		if item.security == "reality" {
			options := map[string]any{}
			if err := json.Unmarshal(service.ClientOptions, &options); err != nil {
				t.Fatal(err)
			}
			if len(options["reality_public_key"].(string)) != 43 || len(options["reality_short_id"].(string)) != 16 {
				t.Fatalf("reality public options = %s", service.ClientOptions)
			}
			if bytes.Contains(service.ClientOptions, []byte("private")) {
				t.Fatal("private reality material leaked into service options")
			}
		}
		input := CreateEndpointInput{
			ServiceID: service.ID, Host: item.protocol + ".example.test", Port: uint16(443 + i),
			MachineID: f.machine, ListenAddress: "127.0.0.1", ListenPort: uint16(18500 + i),
		}
		if item.security == "tls" {
			fingerprint := sha256.Sum256([]byte("cert:" + item.protocol))
			input.TLSCertificateSHA256 = hex.EncodeToString(fingerprint[:])
		}
		endpoint, err := f.svc.CreateEndpoint(f.ctx, f.staff, "endpoint-"+item.protocol, input)
		if err != nil {
			t.Fatalf("%s endpoint: %v", item.protocol, err)
		}
		if item.security == "tls" && len(endpoint.TLSCertificateSHA256) != 64 {
			t.Fatalf("%s TLS fingerprint not returned", item.protocol)
		}
		endpointIDs = append(endpointIDs, endpoint.ID)
	}
	group, err := f.svc.CreateGroup(f.ctx, f.staff, "all-protocols", CreateGroupInput{
		Name: "all-protocols", Region: "local", EndpointIDs: endpointIDs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.GrantRight(f.ctx, f.staff, f.entitlement, "all-rights", GrantRightInput{GroupID: group.ID}); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.PublishRelease(f.ctx, f.staff, f.machine, "all-release", ReleaseInput{ExpiresInSeconds: 120})
	var conflict *RuleError
	if !errors.As(err, &conflict) || conflict.Code != "singbox_capability_missing" ||
		!strings.Contains(conflict.Detail, policy.SingBox114Capability) {
		t.Fatalf("old worker accepted 1.14 release or returned wrong reason: %v", err)
	}
	f.count(0, "SELECT COUNT(*) FROM singbox_releases WHERE machine_id=UNHEX(?)", f.machine)
	f.exec(`UPDATE machines SET capabilities=JSON_ARRAY('singbox_v1',?) WHERE id=UNHEX(?)`, policy.SingBox114Capability, f.machine)
	if _, err := f.svc.PublishRelease(f.ctx, f.staff, f.machine, "all-release", ReleaseInput{ExpiresInSeconds: 120}); err != nil {
		t.Fatal(err)
	}

	var sealed []byte
	if err := f.db.QueryRowContext(f.ctx, `SELECT sealed_artifact FROM singbox_releases
 WHERE machine_id=UNHEX(?) AND revision=1 AND requires_v114=TRUE`, f.machine).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	plain, err := device.OpenProxy(sealed, f.machineKey, mustDecode(f.machine))
	if err != nil {
		t.Fatal(err)
	}
	var manifest artifact.Manifest
	if err := proto.Unmarshal(plain, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.SchemaVersion != policy.SingBox114Schema {
		t.Fatalf("advanced schema = %d", manifest.SchemaVersion)
	}
	plan := manifest.GetProxy()
	if plan == nil || len(plan.Inbounds) != len(profiles) || len(plan.Access.Upsert) != len(profiles) {
		t.Fatalf("matrix plan has %d inbounds, %d bindings", len(plan.GetInbounds()), len(plan.GetAccess().GetUpsert()))
	}
	if hex.EncodeToString(plan.EgressPolicyRef) != egressID {
		t.Fatalf("egress policy ref = %x, want %s", plan.EgressPolicyRef, egressID)
	}
	byProtocol := make(map[string]*artifact.Inbound)
	for _, inbound := range plan.Inbounds {
		byProtocol[inbound.Protocol] = inbound
		if !inbound.RequireDisconnect || !inbound.RequireAccounting {
			t.Fatalf("%s did not require disconnect/accounting", inbound.Protocol)
		}
	}
	for _, item := range profiles {
		inbound := byProtocol[item.protocol]
		if inbound == nil || inbound.LinkTransport != item.transport || inbound.SecurityMode != item.security ||
			inbound.Listener == nil || !bytes.Equal(inbound.Listener.Address, []byte{127, 0, 0, 1}) {
			t.Fatalf("%s inbound = %+v", item.protocol, inbound)
		}
		expectedListener := artifact.Listener_TCP
		if item.transport == "quic" || item.protocol == "mieru" {
			expectedListener = artifact.Listener_UDP
		}
		if inbound.Listener.Transport != expectedListener {
			t.Fatalf("%s listener transport = %v", item.protocol, inbound.Listener.Transport)
		}
		options := inbound.GetSingbox()
		switch item.protocol {
		case "vless":
			if inbound.FlowKey != "xtls-rprx-vision" || options.RealityMaxTimeDifference != "30s" ||
				len(inbound.SealedCertificateRef) != 0 || len(options.RealityPrivateKey) != 43 ||
				len(options.RealityShortId) != 1 || options.RealityHandshakeServer != "reality.example.test" ||
				options.RealityHandshakePort != 443 || options.RealityServerName != "reality.example.test" {
				t.Fatalf("vless reality options = %+v", options)
			}
		case "vmess":
			if options.AlterId != 0 || options.WsPath != "/vmess" || len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("vmess options = %+v", options)
			}
		case "trojan":
			if options.GrpcService != "grpc-service" || len(inbound.SealedCertificateRef) != 0 || len(options.RealityPrivateKey) != 43 {
				t.Fatalf("trojan options = %+v", options)
			}
		case "shadowsocks":
			if options.Method != "2022-blake3-aes-256-gcm" || len(options.ServerPassword) != 44 ||
				!options.MultiplexEnabled || !options.MultiplexPadding || !options.BrutalEnabled ||
				options.BrutalUpMbps != 100 || options.BrutalDownMbps != 25 {
				t.Fatalf("shadowsocks options = %+v", options)
			}
		case "shadowtls":
			if options.ShadowtlsHandshakeServer != "cdn.example.test" || options.Method != subscription.DefaultShadowsocksMethod ||
				len(options.ServerPassword) != 24 || len(inbound.SealedCertificateRef) != 0 {
				t.Fatal("ShadowTLS handshake, default 2022 method, or service key missing")
			}
		case "hysteria":
			if options.UpMbps != 50 || options.DownMbps != 20 || options.Obfs != "salamander" ||
				len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("hysteria options = %+v", options)
			}
		case "hysteria2":
			if options.UpMbps != 0 || options.DownMbps != 0 || len(inbound.SealedCertificateRef) != 32 ||
				options.Obfs != "salamander" || len(options.ObfsPassword) != 43 || options.MasqueradeType != "string" ||
				options.MasqueradeStatus != 200 || options.MasqueradeContentType != "text/plain" ||
				options.MasqueradeContent != "worker-only" || !strings.Contains(options.EchKey, "BEGIN ECH KEYS") {
				t.Fatalf("hysteria2 options = %+v", options)
			}
		case "tuic":
			if options.CongestionControl != "bbr" || !options.ZeroRttHandshake || len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("tuic options = %+v", options)
			}
		case "naive":
			if !inbound.Udp || options.CongestionControl != "bbr" || len(inbound.SealedCertificateRef) != 32 {
				t.Fatal("missing Naive QUIC listener or BBR mapping")
			}
		case "anytls":
			if !options.KernelTx || !options.KernelRx || len(inbound.SealedCertificateRef) != 32 {
				t.Fatal("missing AnyTLS kernel TLS flags")
			}
		case "mieru":
			if options.MieruTransport != "UDP" || options.TrafficPattern != "CAE=" {
				t.Fatalf("mieru options = %+v", options)
			}
		}
	}

	byBindingProtocol := make(map[string][]byte)
	for _, binding := range plan.Access.Upsert {
		if binding.EntitlementRevision != 2 || binding.Generation != 1 {
			t.Fatal("a group grant must advance only the entitlement revision")
		}
		identity := binding.GetProtocol()
		byBindingProtocol[identity.Protocol] = identity.SealedMaterial
		if len(binding.EndpointIds) != 1 || binding.ValidUntilMs <= binding.ValidFromMs {
			t.Fatalf("binding = %+v", binding)
		}
		if hex.EncodeToString(binding.AccessPolicyId) != policyID {
			t.Fatalf("binding policy id = %x, want %s", binding.AccessPolicyId, policyID)
		}
		if binding.AccessPolicy == nil || binding.AccessPolicy.MaxConnections != 4 || binding.AccessPolicy.MaxDevices != 2 ||
			binding.AccessPolicy.RateBps != 1000000 {
			t.Fatalf("embedded policy = %+v", binding.AccessPolicy)
		}
	}
	for protocol, size := range map[string]int{
		"vless": 36, "vmess": 36, "trojan": 43, "shadowsocks": 32, "shadowtls": 68, "hysteria": 43,
		"hysteria2": 43, "tuic": 80, "naive": 61, "anytls": 43, "mieru": 61,
	} {
		if len(byBindingProtocol[protocol]) != size {
			t.Fatalf("%s worker material length = %d want %d", protocol, len(byBindingProtocol[protocol]), size)
		}
	}

	// Verify the compiler's reality private key derives the public key stored
	// for clients, without ever persisting the private half.
	realityOptions := byProtocol["vless"].GetSingbox()
	privateRaw, err := base64.RawURLEncoding.DecodeString(realityOptions.RealityPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().NewPrivateKey(privateRaw)
	if err != nil {
		t.Fatal(err)
	}
	var vlessService ServiceRecord
	page, err := f.svc.ServicesPage(f.ctx, f.staff, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range page {
		if item.Protocol == "vless" {
			vlessService = item
		}
	}
	var publicOptions map[string]any
	if err := json.Unmarshal(vlessService.ClientOptions, &publicOptions); err != nil {
		t.Fatal(err)
	}
	if publicOptions["reality_public_key"] != base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()) {
		t.Fatal("stored reality public key does not match server private key")
	}

	// Exercise client rendering for the entire matrix one protocol at a time.
	rawToken := bytes.Repeat([]byte{0x29}, 32)
	token := base64.RawURLEncoding.EncodeToString(rawToken)
	tokenDigest := sha256.Sum256(rawToken)
	f.exec(`INSERT INTO subscription_tokens(digest,principal_id,project_id,entitlement_id,kind,expires_at)
 VALUES(?,UNHEX(?),UNHEX(?),UNHEX(?),'subscription',UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		tokenDigest[:], f.principal, f.project, f.entitlement)
	f.exec(`UPDATE assignments SET active_rev=1,state='active'
 WHERE id=UNHEX(?) AND machine_id=UNHEX(?) AND module=4`, f.machine, f.machine)
	f.exec(`UPDATE proxy_endpoint_placements SET enabled=TRUE WHERE machine_id=UNHEX(?)`, f.machine)
	f.exec(`UPDATE proxy_endpoint_targets SET ready_until=UTC_TIMESTAMP(6)+INTERVAL 2 MINUTE WHERE assignment_id=UNHEX(?)`, f.machine)
	f.exec(`UPDATE proxy_endpoints SET published_revision=1`)
	f.exec(`UPDATE machines SET lifecycle='online',session_epoch=1 WHERE id=UNHEX(?)`, f.machine)
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 VALUES(UNHEX(?),UNHEX(?),1,UNHEX(?),?,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, f.machine, testOpaqueHex(t),
		testOpaqueHex(t), f.certDigest)
	subSvc, err := subscription.New(f.db, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := subSvc.RenderToken(f.ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(rendered, &config); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"worker-only", "masquerade_", "ECH KEYS", "kernel_tx", "kernel_rx", "reality_max_time_difference",
		realityOptions.RealityPrivateKey, byProtocol["trojan"].Singbox.RealityPrivateKey} {
		if bytes.Contains(rendered, []byte(forbidden)) {
			t.Fatal("server-only data leaked into client subscription")
		}
	}
	publicECH, privateECH, err := proxyidentity.DeriveECH(f.secret, mustDecode(serviceIDs["hysteria2"]), "public.example.test")
	if err != nil || byProtocol["hysteria2"].Singbox.EchKey != privateECH {
		t.Fatal("worker ECH key not derived from the service")
	}
	stls, innerSS, ok := strings.Cut(string(byBindingProtocol["shadowtls"]), "\n")
	if !ok {
		t.Fatal("missing ShadowTLS credential pair")
	}
	types := make([]string, 0, len(config.Outbounds))
	for _, outbound := range config.Outbounds {
		types = append(types, outbound["type"].(string))
		switch outbound["type"] {
		case "vless":
			if outbound["flow"] != "xtls-rprx-vision" {
				t.Fatal("missing Vision over Reality")
			}
		case "trojan":
			if outbound["tls"].(map[string]any)["reality"] == nil || outbound["transport"].(map[string]any)["type"] != "grpc" {
				t.Fatal("missing Trojan Reality or gRPC transport")
			}
		case "shadowsocks":
			if outbound["detour"] != nil {
				if outbound["password"] != byProtocol["shadowtls"].Singbox.ServerPassword+":"+innerSS {
					t.Fatal("ShadowTLS inner Shadowsocks credential mismatch")
				}
				break
			}
			mux := outbound["multiplex"].(map[string]any)
			brutal := mux["brutal"].(map[string]any)
			if mux["protocol"] != "smux" || mux["padding"] != true || brutal["enabled"] != true ||
				brutal["up_mbps"] != float64(25) || brutal["down_mbps"] != float64(100) {
				t.Fatal("client mux or Brutal direction mismatch")
			}
		case "shadowtls":
			if outbound["password"] != stls || outbound["version"] != float64(3) {
				t.Fatal("ShadowTLS version or outer credentials mismatch")
			}
		case "hysteria":
			alpn := outbound["tls"].(map[string]any)["alpn"].([]any)
			if outbound["up_mbps"] != float64(20) || outbound["down_mbps"] != float64(50) ||
				len(alpn) != 1 || alpn[0] != "h3" {
				t.Fatal("Hysteria client rates or ALPN mismatch")
			}
		case "hysteria2":
			ech := outbound["tls"].(map[string]any)["ech"].(map[string]any)
			obfs := outbound["obfs"].(map[string]any)
			if ech["enabled"] != true || ech["config"].([]any)[0] != publicECH ||
				obfs["type"] != "salamander" || obfs["password"] != byProtocol["hysteria2"].Singbox.ObfsPassword {
				t.Fatal("Hysteria2 client ECH or obfs mismatch")
			}
		case "tuic":
			if outbound["udp_over_stream"] != true || outbound["zero_rtt_handshake"] != true || outbound["udp_relay_mode"] != nil {
				t.Fatal("TUIC client options mismatch")
			}
		case "naive":
			if outbound["quic"] != true || outbound["quic_congestion_control"] != "bbr2" || outbound["tls"].(map[string]any)["alpn"] != nil {
				t.Fatal("Naive QUIC client options mismatch")
			}
		case "mieru":
			if outbound["transport"] != "UDP" || outbound["multiplexing"] != "MULTIPLEXING_LOW" ||
				outbound["traffic_pattern"] != byProtocol["mieru"].Singbox.TrafficPattern {
				t.Fatal("Mieru client options mismatch")
			}
		}
	}
	sort.Strings(types)
	want := []string{"shadowsocks"} // the inner ShadowTLS outbound
	for _, item := range profiles {
		want = append(want, item.protocol)
	}
	sort.Strings(want)
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("rendered protocol set %v want %v", types, want)
	}

	// The MariaDB CI job gives the worker these short-lived test credentials
	// in a private directory. Keep the API build independent of sing-box.
	if dir := os.Getenv("EDGE_SINGBOX_MATRIX_DIR"); dir != "" {
		for name, data := range map[string][]byte{"manifest.pb": plain, "subscription.json": rendered} {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}

	f.exec(`UPDATE machines SET capabilities=JSON_ARRAY('singbox_v1') WHERE id=UNHEX(?)`, f.machine)
	if _, err := subSvc.RenderToken(f.ctx, token); !errors.Is(err, subscription.ErrNoReadyEndpoints) {
		t.Fatalf("downgraded worker still ready: %v", err)
	}
}

func TestQUICInboundOptions(t *testing.T) {
	secret, service := testDigest(), testOpaqueID(t)
	compile := func(protocol, raw string) *artifact.SingBoxOptions {
		t.Helper()
		p := policy.Profile{Protocol: protocol, Transport: "quic", Security: "tls"}
		o, err := subscription.ParseServiceOptions(p, []byte(raw))
		if err != nil {
			t.Fatalf("parse %s options: %v", protocol, err)
		}
		in, err := buildInbound(placedEndpoint{
			EndpointID: testOpaqueID(t), ServiceID: service, Protocol: protocol, Options: o, LinkTransport: "quic", SecurityMode: "tls",
			ListenIP: []byte{127, 0, 0, 1}, ListenPort: 8443, CertSHA: testDigest(),
		}, mustDecode(SubscriptionRealmID), secret)
		if err != nil || !in.Udp || in.Listener.Transport != artifact.Listener_UDP {
			t.Fatalf("%s QUIC listener: %v", protocol, err)
		}
		return in.Singbox
	}
	for control, want := range map[string]string{"cubic": "cubic", "reno": "reno", "bbr": "bbr", "bbr2": "bbr"} {
		o := compile("naive", `{"congestion_control":"`+control+`"}`)
		if o.CongestionControl != want {
			t.Errorf("Naive inbound control from %s = %q want %s", control, o.CongestionControl, want)
		}
	}
	file := compile("hysteria2", `{"masquerade_type":"file","masquerade_directory":"site","ech_public_name":"public.example.org"}`)
	proxy := compile("hysteria2", `{"masquerade_type":"proxy","masquerade_url":"https://example.org/","ech_public_name":"public.example.org"}`)
	if file.MasqueradeType != "file" || file.MasqueradeDirectory != "site" || file.MasqueradeUrl != "" ||
		proxy.MasqueradeType != "proxy" || proxy.MasqueradeUrl != "https://example.org/" || proxy.MasqueradeDirectory != "" ||
		file.EchKey == "" || proxy.EchKey != file.EchKey {
		t.Fatal("incorrect Hysteria2 masquerade projection or inconsistent ECH material on the same service")
	}
	hy := compile("hysteria", `{"up_mbps":20,"down_mbps":50,"obfs":"salamander"}`)
	if hy.UpMbps != 50 || hy.DownMbps != 20 || hy.Obfs != "salamander" {
		t.Fatalf("hysteria server rates not swapped: %+v", hy)
	}
}
