package agent

import (
	"context"
	"encoding/base64"
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	pb "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/netpolicy"
	"edge.local/platform/contracts/policy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const (
	workerProbeTimeout = 2 * time.Second
	maxWorkerFeatures  = policy.MaxWorkerFeatures
)

var workerFeatureAllowlist = map[pb.Module]map[string]bool{
	pb.Module_PROXY: {
		"http": true, "socks5": true, "tcp": true, "udp": true,
		"loopback_only": true, "public_egress": true, "ipv6": true, "disconnect": true, "accounting": true,
		"singbox_v1": true, policy.SingBox114Capability: true,
	},
	pb.Module_CDN: {
		"cdn_multi_listener": true, "cdn_https_v1": true, "http2": true, "http3": true, "tls": true,
		"cache_memory": true, "cache_disk": true, "websocket": true, "origin_http3": true,
	},
	pb.Module_ROUTING: {
		"bird": true, "wireguard_kernel": true, "routing_v1": true, netpolicy.HostCapability: true,
		"ecmp": true, "rpki": true, "kernel_fib": true,
	},
}

func init() {
	for _, name := range policy.ProxyProtocolsV1() {
		workerFeatureAllowlist[pb.Module_PROXY][name] = true
	}
}

func cloneTarget(target *pb.Target) *pb.Target {
	if target == nil {
		return nil
	}
	return &pb.Target{
		Module:       target.Module,
		ResourceId:   append([]byte(nil), target.ResourceId...),
		AssignmentId: append([]byte(nil), target.AssignmentId...),
	}
}

func (s *store) rememberLoadedTargets() {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	s.workerTargets = make(map[pb.Module]*pb.Target)
	for _, worker := range []*workerState{s.Proxy, s.CDN, s.Routing} {
		if worker == nil || worker.Latest == nil || worker.Latest.Desired == nil || worker.Latest.Desired.Target == nil {
			continue
		}
		target := worker.Latest.Desired.Target
		s.workerTargets[target.Module] = cloneTarget(target)
	}
}

func (s *store) rememberWorkerTarget(target *pb.Target) {
	if target == nil {
		return
	}
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.workerTargets == nil {
		s.workerTargets = make(map[pb.Module]*pb.Target)
	}
	s.workerTargets[target.Module] = cloneTarget(target)
}

func (s *store) workerTarget(module pb.Module) *pb.Target {
	s.healthMu.RLock()
	defer s.healthMu.RUnlock()
	return cloneTarget(s.workerTargets[module])
}

func validHealthVersion(v *pb.Version, module pb.Module) bool {
	return v != nil && v.Target != nil && v.Target.Module == module &&
		len(v.Target.ResourceId) == 16 && len(v.Target.AssignmentId) == 16 &&
		v.Revision > 0 && len(v.ContentSha256) == 32
}

func probeReason(value string) string {
	if value == "" {
		return ""
	}
	if len(value) > 64 || !utf8.ValidString(value) {
		return "not_ready"
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_' {
			return "not_ready"
		}
	}
	return value
}

func probeText(value string, limit int) (string, bool) {
	if !utf8.ValidString(value) || value == "" || len([]rune(value)) > limit || strings.TrimSpace(value) != value ||
		strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", false
	}
	return value, true
}

func probeFeatures(module pb.Module, reported []string) []string {
	allowed := workerFeatureAllowlist[module]
	seen := make(map[string]bool)
	out := make([]string, 0, min(len(reported), maxWorkerFeatures))
	for _, feature := range reported {
		valid := allowed[feature]
		if !valid && module == pb.Module_CDN {
			_, valid = policy.CDNBinding(feature)
		}
		if raw, ok := strings.CutPrefix(feature, netpolicy.PublicKeyFeature); ok && module == pb.Module_ROUTING && len(raw) == 43 {
			public, err := base64.RawURLEncoding.Strict().DecodeString(raw)
			valid = err == nil && len(public) == 32
		}
		if !valid || seen[feature] {
			continue
		}
		seen[feature] = true
		out = append(out, feature)
		if len(out) == maxWorkerFeatures {
			break
		}
	}
	sort.Strings(out)
	return out
}

func (s *store) probeWorkerHealth(ctx context.Context, module pb.Module, dir string) *pb.Health {
	return s.probeWorker(ctx, module, dir, true)
}

func (s *store) probeWorker(ctx context.Context, module pb.Module, dir string, includeStatus bool) *pb.Health {
	health := &pb.Health{Module: module, LastProbeUnixMs: time.Now().UnixMilli()}
	if dir == "" {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, workerProbeTimeout)
	defer cancel()
	socket := filepath.Join(dir, "worker.sock")
	conn, err := grpc.NewClient("passthrough:///edge-worker-health",
		grpc.WithContextDialer(func(c context.Context, _ string) (net.Conn, error) {
			return dialWorker(c, socket)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(),
		grpc.WithDisableServiceConfig(), grpc.WithNoProxy())
	if err != nil {
		health.ReasonCode = "worker_unavailable"
		return health
	}
	defer conn.Close()
	client := local.NewWorkloadClient(conn)
	capabilities, err := client.Describe(probeCtx, &local.DescribeRequest{}, grpc.MaxCallRecvMsgSize(1<<20))
	if err != nil {
		if status.Code(err) == codes.DeadlineExceeded {
			health.ReasonCode = "probe_timeout"
		} else {
			health.ReasonCode = "worker_unavailable"
		}
		return health
	}
	health.Reachable = true
	if capabilities.GetModule() != module {
		health.ReasonCode = "module_mismatch"
		return health
	}
	buildID, ok := probeText(capabilities.GetBuildId(), 128)
	if !ok {
		health.ReasonCode = "invalid_capability"
		return health
	}
	health.BuildId = buildID
	health.Features = probeFeatures(module, capabilities.GetFeatures())
	if module == pb.Module_PROXY && !slices.Contains(capabilities.SchemaVersions, policy.SingBox114Schema) {
		health.Features = slices.DeleteFunc(health.Features, func(f string) bool { return f == policy.SingBox114Capability })
	}
	if !includeStatus {
		return health
	}
	response, err := client.Status(probeCtx, &local.StatusRequest{Target: s.workerTarget(module)}, grpc.MaxCallRecvMsgSize(1<<20))
	if err != nil {
		switch status.Code(err) {
		case codes.NotFound:
			health.ReasonCode = "target_unknown"
		case codes.DeadlineExceeded:
			health.ReasonCode = "probe_timeout"
		default:
			health.ReasonCode = "status_unavailable"
		}
		return health
	}
	workerHealth := response.GetHealth()
	if workerHealth == nil || workerHealth.Active != nil && !validHealthVersion(workerHealth.Active, module) {
		health.ReasonCode = "invalid_status"
		return health
	}
	health.Active = workerHealth.Active
	if module == pb.Module_CDN && workerHealth.CdnCache != nil {
		if validCDNCache(workerHealth.CdnCache) {
			health.CdnCache = workerHealth.CdnCache
		} else {
			health.Ready = false
			health.ReasonCode = "invalid_status"
			return health
		}
	}
	if module == pb.Module_ROUTING {
		health.BirdFibCount = workerHealth.BirdFibCount
		health.KernelFibCount = workerHealth.KernelFibCount
		health.MultipathRouteCount = workerHealth.MultipathRouteCount
		if !validRoutingSample(workerHealth) {
			health.BirdFibCount, health.KernelFibCount, health.MultipathRouteCount = 0, 0, 0
			health.ReasonCode = "invalid_routing_sample"
			return health
		}
		health.RoutingPeers = workerHealth.RoutingPeers
	}
	health.Ready = workerHealth.Ready
	health.ReasonCode = probeReason(workerHealth.ReasonCode)
	if health.Ready && health.Active == nil {
		health.Ready = false
		health.ReasonCode = "invalid_status"
	}
	if !health.Ready && health.ReasonCode == "" {
		health.ReasonCode = "not_ready"
	}
	if (module == pb.Module_PROXY || module == pb.Module_CDN) && s.usage != nil && s.usage.index != nil && s.usage.index.Check(maxUsageBatchBytes) != nil {
		health.Ready = false
		health.ReasonCode = "usage_backlog"
	}
	if module == pb.Module_CDN && s.access != nil && s.access.index != nil && s.access.index.Check(maxAccessBatchBytes) != nil {
		health.Ready = false
		health.ReasonCode = "access_backlog"
	}
	if ready, ok := s.ingestReady.Load(dir); ok && ready == false {
		health.Ready = false
		health.ReasonCode = "ingest_unavailable"
	}
	now := time.Now()
	health.LastProbeUnixMs = now.UnixMilli()
	if module == pb.Module_ROUTING && workerHealth.LastProbeUnixMs != 0 {
		sampled := time.UnixMilli(workerHealth.LastProbeUnixMs)
		if sampled.Sub(now) > 5*time.Second || now.Sub(sampled) > 30*time.Second+workerProbeTimeout {
			return &pb.Health{
				Module:          module,
				LastProbeUnixMs: now.UnixMilli(),
				Reachable:       true,
				BuildId:         buildID,
				Features:        health.Features,
				Active:          health.Active,
				ReasonCode:      "stale_routing_sample",
			}
		}
		health.LastProbeUnixMs = workerHealth.LastProbeUnixMs
	}
	return health
}

// Reject only the invalid module's diagnostic fields, keeping the machine
// sample and any valid degraded BIRD/FIB observations.
func validRoutingSample(h *pb.Health) bool {
	if h.BirdFibCount > 1_000_000_000 || h.KernelFibCount > 1_000_000_000 || h.MultipathRouteCount > 1_000_000_000 ||
		len(h.RoutingPeers) > 64 || len(h.RoutingPeers) > 0 && h.Active == nil ||
		h.Ready && h.BirdFibCount != 0 && h.KernelFibCount != h.BirdFibCount {
		return false
	}
	seen := make(map[string]bool, len(h.RoutingPeers))
	for i, p := range h.RoutingPeers {
		if p == nil || len(p.PeerId) != 16 || seen[string(p.PeerId)] || len(p.ProtoReflect().GetUnknown()) > 0 ||
			p.AcceptedCount > 10_000_000 || p.ExportedCount > 10_000_000 || p.KernelExportedCount > 1_000_000_000 ||
			i > 0 && h.RoutingPeers[0].KernelExportedCount != p.KernelExportedCount ||
			h.BirdFibCount != 0 && p.KernelExportedCount != h.BirdFibCount || h.Ready && h.KernelFibCount != p.KernelExportedCount {
			return false
		}
		switch p.State {
		case "unknown", "idle", "connect", "active", "opensent", "openconfirm", "established", "close":
		default:
			return false
		}
		seen[string(p.PeerId)] = true
	}
	return true
}

func validCDNCache(stats *pb.CDNCacheStats) bool {
	if stats == nil || len(stats.ProtoReflect().GetUnknown()) > 0 {
		return false
	}
	if stats.MemoryLimit > 4<<30 || stats.DiskLimit > 16<<30 {
		return false
	}
	if stats.MemoryBytes > stats.MemoryLimit || stats.DiskBytes > stats.DiskLimit {
		return false
	}
	return stats.DiskPendingBytes <= stats.DiskLimit-stats.DiskBytes
}

func (s *store) workerHealth(ctx context.Context) []*pb.Health {
	type request struct {
		module pb.Module
		dir    string
	}
	requests := make([]request, 0, 2)
	if s.proxyDir != "" {
		requests = append(requests, request{pb.Module_PROXY, s.proxyDir})
	}
	if s.cdnDir != "" {
		requests = append(requests, request{pb.Module_CDN, s.cdnDir})
	}
	if s.routingDir != "" {
		requests = append(requests, request{pb.Module_ROUTING, s.routingDir})
	}
	if len(requests) == 0 {
		return nil
	}
	results := make(chan *pb.Health, len(requests))
	for _, item := range requests {
		item := item
		go func() { results <- s.probeWorkerHealth(ctx, item.module, item.dir) }()
	}
	health := make([]*pb.Health, 0, len(requests))
	for range requests {
		if result := <-results; result != nil {
			health = append(health, result)
		}
	}
	sort.Slice(health, func(i, j int) bool { return health[i].Module < health[j].Module })
	return health
}
