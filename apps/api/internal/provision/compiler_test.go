package provision

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"edge.local/platform/apps/api/internal/subscription"
	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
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
		{"vless", "tcp", "reality", "", `{"server_name":"reality.example.test"}`},
		{"vmess", "ws", "tls", "", `{"server_name":"vmess.example.test","ws_path":"/vmess","security":"auto","alter_id":0}`},
		{"trojan", "grpc", "tls", "", `{"server_name":"trojan.example.test","grpc_service":"grpc-service"}`},
		{"shadowsocks", "tcp", "native", "", `{"method":"2022-blake3-aes-256-gcm"}`},
		{"hysteria", "quic", "tls", "", `{"server_name":"hysteria.example.test","up_mbps":20,"down_mbps":50,"obfs":"salamander"}`},
		{"hysteria2", "quic", "tls", "", `{"server_name":"hysteria2.example.test"}`},
		{"tuic", "quic", "tls", "", `{"server_name":"tuic.example.test","congestion_control":"bbr","udp_relay_mode":"native"}`},
		{"naive", "tcp", "tls", "", `{"server_name":"naive.example.test"}`},
		{"anytls", "tcp", "tls", "", `{"server_name":"anytls.example.test"}`},
		{"mieru", "udp", "native", "", `{"traffic_pattern":"LOW_ENTROPY","multiplexing":"MULTIPLEXING_LOW"}`},
	}
	var endpointIDs []string
	for i, item := range profiles {
		service, err := f.svc.CreateService(f.ctx, f.staff, "service-"+item.protocol, CreateServiceInput{
			Name: "matrix-" + item.protocol, Protocol: item.protocol, MinReady: 1,
			TemplateID: testOpaqueHex(t), LinkTransport: item.transport, SecurityMode: item.security,
			FlowKey: item.flow, ClientOptions: json.RawMessage(item.options),
		})
		if err != nil {
			t.Fatalf("%s service: %v", item.protocol, err)
		}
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
	if _, err := f.svc.PublishRelease(f.ctx, f.staff, f.machine, "all-release", ReleaseInput{ExpiresInSeconds: 120}); err != nil {
		t.Fatal(err)
	}

	var sealed []byte
	if err := f.db.QueryRowContext(f.ctx, `SELECT sealed_artifact FROM singbox_releases
 WHERE machine_id=UNHEX(?) AND revision=1`, f.machine).Scan(&sealed); err != nil {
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
			if len(inbound.SealedCertificateRef) != 0 || len(options.RealityPrivateKey) != 43 ||
				len(options.RealityShortId) != 1 || options.RealityHandshakeServer != "reality.example.test" ||
				options.RealityHandshakePort != 443 || options.RealityServerName != "reality.example.test" {
				t.Fatalf("vless reality options = %+v", options)
			}
		case "vmess":
			if options.AlterId != 0 || options.WsPath != "/vmess" || len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("vmess options = %+v", options)
			}
		case "trojan":
			if options.GrpcService != "grpc-service" || len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("trojan options = %+v", options)
			}
		case "shadowsocks":
			if options.Method != "2022-blake3-aes-256-gcm" || len(options.ServerPassword) != 44 {
				t.Fatalf("shadowsocks options = %+v", options)
			}
		case "hysteria":
			if options.UpMbps != 20 || options.DownMbps != 50 || options.Obfs != "salamander" ||
				len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("hysteria options = %+v", options)
			}
		case "hysteria2":
			if options.UpMbps != 0 || options.DownMbps != 0 || len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("hysteria2 options = %+v", options)
			}
		case "tuic":
			if options.CongestionControl != "bbr" || len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("tuic options = %+v", options)
			}
		case "naive", "anytls":
			if len(inbound.SealedCertificateRef) != 32 {
				t.Fatalf("%s TLS ref missing", item.protocol)
			}
		case "mieru":
			if options.MieruTransport != "UDP" || options.TrafficPattern != "LOW_ENTROPY" {
				t.Fatalf("mieru options = %+v", options)
			}
		}
	}

	byBindingProtocol := make(map[string]int)
	for _, binding := range plan.Access.Upsert {
		if binding.EntitlementRevision != 2 || binding.Generation != 1 {
			t.Fatal("a group grant must advance only the entitlement revision")
		}
		identity := binding.GetProtocol()
		byBindingProtocol[identity.Protocol] = len(identity.SealedMaterial)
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
		"vless": 36, "vmess": 36, "trojan": 43, "shadowsocks": 32, "hysteria": 43,
		"hysteria2": 43, "tuic": 80, "naive": 61, "anytls": 43, "mieru": 61,
	} {
		if byBindingProtocol[protocol] != size {
			t.Fatalf("%s worker material length = %d want %d", protocol, byBindingProtocol[protocol], size)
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
	types := make([]string, 0, len(config.Outbounds))
	for _, outbound := range config.Outbounds {
		types = append(types, outbound["type"].(string))
	}
	sort.Strings(types)
	want := make([]string, 0, len(profiles))
	for _, item := range profiles {
		want = append(want, item.protocol)
	}
	sort.Strings(want)
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("rendered protocol set %v want %v", types, want)
	}

}
