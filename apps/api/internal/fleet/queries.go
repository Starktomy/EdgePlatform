package fleet

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"edge.local/platform/contracts/netpolicy"
	"edge.local/platform/contracts/policy"
)

type Footprint struct {
	Region    string `json:"region"`
	Facility  string `json:"facility"`
	Clusters  int    `json:"clusters"`
	Nodes     int    `json:"proxy_nodes"`
	FreeMbps  uint32 `json:"free_mbps"`
	Budgeted  bool   `json:"budgeted"`
	Peers     int    `json:"peers"`
	Tunnels   int    `json:"tunnels"`
	Addresses int    `json:"addresses"`
}

type Machine struct {
	Footprint    *Footprint     `json:"footprint,omitempty"`
	Revision     string         `json:"revision"`
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	FaultDomain  string         `json:"fault_domain"`
	Lifecycle    string         `json:"lifecycle"`
	Epoch        string         `json:"session_epoch"`
	Owner        string         `json:"owner_api,omitempty"`
	LeaseUntil   string         `json:"lease_until,omitempty"`
	ForwardProxy bool           `json:"forward_proxy"`
	Capabilities []string       `json:"capabilities"`
	Inventory    *Inventory     `json:"inventory,omitempty"`
	Capacity     *Capacity      `json:"capacity,omitempty"`
	Modules      []ModuleHealth `json:"modules,omitempty"`
}

type Inventory struct {
	Hostname         string `json:"hostname"`
	OS               string `json:"os"`
	Arch             string `json:"arch"`
	AgentVersion     string `json:"agent_version"`
	LogicalCPUs      uint64 `json:"logical_cpus"`
	CPUModel         string `json:"cpu_model"`
	MemoryTotalBytes uint64 `json:"memory_total_bytes"`
	DiskTotalBytes   uint64 `json:"disk_total_bytes"`
	SampledAt        string `json:"sampled_at"`
	ReceivedAt       string `json:"received_at"`
}

type Capacity struct {
	SampledAt       string `json:"sampled_at"`
	CPUMillis       uint64 `json:"cpu_millis"`
	MemoryUsedBytes uint64 `json:"memory_used_bytes"`
	DiskUsedBytes   uint64 `json:"disk_used_bytes"`
	OpenFDs         uint64 `json:"open_fds"`
}

type CacheStats struct {
	MemoryBytes      uint64 `json:"memory_bytes"`
	MemoryLimit      uint64 `json:"memory_limit"`
	DiskBytes        uint64 `json:"disk_bytes"`
	DiskLimit        uint64 `json:"disk_limit"`
	MemoryHits       uint64 `json:"memory_hits"`
	DiskHits         uint64 `json:"disk_hits"`
	Misses           uint64 `json:"misses"`
	Bypasses         uint64 `json:"bypasses"`
	MemoryEvictions  uint64 `json:"memory_evictions"`
	DiskEvictions    uint64 `json:"disk_evictions"`
	Coalesced        uint64 `json:"coalesced"`
	DiskWrites       uint64 `json:"disk_writes"`
	DiskWriteErrors  uint64 `json:"disk_write_errors"`
	DiskWriteMicros  uint64 `json:"disk_write_micros"`
	DiskPendingBytes uint64 `json:"disk_pending_bytes"`
}

type ModuleHealth struct {
	CDNCache            *CacheStats `json:"cdn_cache,omitempty"`
	Module              string      `json:"module"`
	Reachable           bool        `json:"reachable"`
	Ready               bool        `json:"ready"`
	BuildID             string      `json:"build_id,omitempty"`
	Features            []string    `json:"features"`
	ActiveRevision      string      `json:"active_revision,omitempty"`
	ActiveContentSHA256 string      `json:"active_content_sha256,omitempty"`
	ReasonCode          string      `json:"reason_code,omitempty"`
	LastProbeUnixMs     uint64      `json:"last_probe_unix_ms"`
}

type ProbeStatus struct {
	ID            string `json:"id"`
	State         string `json:"state"`
	CreatedAt     string `json:"created_at"`
	Receipt       string `json:"receipt_id,omitempty"`
	ExecutedUnder string `json:"executed_under_epoch,omitempty"`
	ReceivedAt    string `json:"received_at,omitempty"`
}

// A crashed replica cannot mark its sessions offline. Hide stale sessions
// using the database clock even when the stored lifecycle still says online.
const effectiveState = "CASE WHEN m.lifecycle='online' AND s.machine_id IS NULL THEN 'unknown' ELSE m.lifecycle END"
const machineQuery = `SELECT LOWER(HEX(m.id)),m.metadata_revision,m.name,m.fault_domain,
 ` + effectiveState + `,m.session_epoch,
 COALESCE(LOWER(HEX(s.owner_api)),''),COALESCE(DATE_FORMAT(s.lease_until,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 EXISTS(SELECT 1 FROM forward_control f WHERE f.id=1 AND f.machine_id=m.id),m.capabilities` + machineScope

const machineScope = ` FROM machines m LEFT JOIN machine_sessions s ON s.machine_id=m.id AND s.epoch=m.session_epoch
 AND s.lease_until>UTC_TIMESTAMP(6) AND m.lifecycle IN ('online','draining')
 AND EXISTS(SELECT 1 FROM machine_credentials c WHERE c.machine_id=m.id AND c.cert_digest=s.cert_digest
 AND c.auth_epoch=m.auth_epoch AND c.revoked_at IS NULL AND c.expires_at>UTC_TIMESTAMP(6))
 WHERE m.org_id=UNHEX(?)`

func readMachine(row interface{ Scan(...any) error }) (Machine, error) {
	var m Machine
	var capabilities []byte
	err := row.Scan(&m.ID, &m.Revision, &m.Name, &m.FaultDomain, &m.Lifecycle, &m.Epoch, &m.Owner, &m.LeaseUntil, &m.ForwardProxy, &capabilities)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	if err == nil {
		err = json.Unmarshal(capabilities, &m.Capabilities)
	}
	if m.Capabilities == nil {
		m.Capabilities = []string{}
	}
	return m, err
}

type MachineFilter struct {
	Search, Lifecycle, Capability string
}

func (s *Service) Machines(ctx context.Context, after string, limit int) ([]Machine, error) {
	return s.SearchMachines(ctx, after, limit, MachineFilter{})
}

func (s *Service) SearchMachines(ctx context.Context, after string, limit int, filter MachineFilter) ([]Machine, error) {
	if limit <= 0 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	query := machineQuery
	args := []any{scope}
	if filter.Search != "" {
		if !validText(filter.Search, 128) {
			return nil, ErrInvalid
		}
		query += ` AND (INSTR(LOWER(m.name),?) OR INSTR(LOWER(m.fault_domain),?) OR INSTR(LOWER(HEX(m.id)),?)
		OR EXISTS(SELECT 1 FROM machine_inventory i WHERE i.machine_id=m.id AND INSTR(LOWER(i.hostname),?)))`
		term := strings.ToLower(filter.Search)
		args = append(args, term, term, term, term)
	}
	if filter.Lifecycle != "" {
		switch filter.Lifecycle {
		case "online", "unknown", "draining", "created", "enrolled", "revoked":
			query += " AND " + effectiveState + "=?"
			args = append(args, filter.Lifecycle)
		default:
			return nil, ErrInvalid
		}
	}
	if filter.Capability != "" {
		if !validText(filter.Capability, 64) {
			return nil, ErrInvalid
		}
		query += " AND JSON_CONTAINS(m.capabilities,JSON_QUOTE(?))"
		args = append(args, filter.Capability)
	}
	if after != "" {
		query += " AND m.id>UNHEX(?)"
		args = append(args, after)
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY m.id LIMIT ?", append(args, limit+1)...)

	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Machine, 0)
	for rows.Next() {
		m, err := readMachine(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachFootprints(ctx, items); err != nil {
		return nil, err
	}
	return items, s.attachTelemetry(ctx, items)
}

// CDNMachines lists platform nodes that advertised the CDN worker capability
// and have not been revoked. The caller receives the same inventory and
// capacity view as the machine inventory without needing direct SQL access.
func (s *Service) CDNMachines(ctx context.Context, after string, limit int) ([]Machine, error) {
	if limit <= 0 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	rows, err := s.db.QueryContext(ctx, machineQuery+`
 AND m.lifecycle<>'revoked'
 AND JSON_CONTAINS(m.capabilities, '"cdn_https_v1"')
 AND (?='' OR m.id>UNHEX(?)) ORDER BY m.id LIMIT ?`, scope, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Machine, 0, limit+1)
	for rows.Next() {
		item, err := readMachine(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, s.attachTelemetry(ctx, items)
}

func (s *Service) Machine(ctx context.Context, id string) (Machine, error) {
	if !validID(id) {
		return Machine{}, ErrInvalid
	}
	m, err := readMachine(s.db.QueryRowContext(ctx, machineQuery+" AND m.id=UNHEX(?)", scope, id))
	if err != nil {
		return m, err
	}
	items := []Machine{m}
	if err = s.attachFootprints(ctx, items); err != nil {
		return m, err
	}
	err = s.attachTelemetry(ctx, items)
	return items[0], err
}

// Keep internal membership and routing counts on the machine-staff endpoints.
func (s *Service) attachFootprints(ctx context.Context, items []Machine) error {
	if len(items) == 0 {
		return nil
	}
	byID := make(map[string]*Machine, len(items))
	args := []any{scope}
	for i := range items {
		byID[items[i].ID] = &items[i]
		args = append(args, items[i].ID)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT LOWER(HEX(m.id)),COALESCE(p.region,''),COALESCE(p.facility,''),
 COALESCE(p.capacity_mbps-p.cdn_mbps-p.proxy_mbps,0),COALESCE(p.capacity_mbps>0,0),
 (SELECT COUNT(*) FROM pool_members pm JOIN cdn_cluster_members cm ON cm.member_id=pm.id WHERE pm.machine_id=m.id),
 (SELECT COUNT(*) FROM proxy_nodes n WHERE n.machine_id=m.id),
 (SELECT COUNT(*) FROM bgp_peers b WHERE b.plan_id=r.id AND b.enabled),
 (SELECT COUNT(*) FROM wireguard_ends e WHERE e.plan_id=r.id)+(SELECT COUNT(*) FROM routing_service_ends e WHERE e.plan_id=r.id),
 COALESCE(JSON_LENGTH(ps.summary,'$.host_addresses'),0)
 FROM machines m LEFT JOIN machine_resource_policies p ON p.machine_id=m.id
 LEFT JOIN assignments a ON a.machine_id=m.id AND a.module=2 AND a.retired_at IS NULL
 LEFT JOIN router_plans r ON r.assignment_id=a.id AND r.revision=a.active_rev
 LEFT JOIN routing_plan_specs ps ON ps.plan_id=r.id
 WHERE m.org_id=UNHEX(?) AND m.id IN (`+strings.Repeat("UNHEX(?),", len(items)-1)+`UNHEX(?))`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var f Footprint
		if err := rows.Scan(&id, &f.Region, &f.Facility, &f.FreeMbps, &f.Budgeted, &f.Clusters, &f.Nodes, &f.Peers, &f.Tunnels, &f.Addresses); err != nil {
			return err
		}
		if m := byID[id]; m != nil {
			m.Footprint = &f
		}
	}
	return rows.Err()
}

// attachTelemetry fills bounded, newest-only host data from two indexed
// tables. It performs one query for a page rather than one per machine.
func (s *Service) attachTelemetry(ctx context.Context, items []Machine) error {
	if len(items) == 0 {
		return nil
	}
	index := make(map[string]*Machine, len(items))
	args := make([]any, 0, len(items)+1)
	args = append(args, scope)
	placeholders := make([]string, 0, len(items))
	for i := range items {
		index[items[i].ID] = &items[i]
		args = append(args, items[i].ID)
		placeholders = append(placeholders, "UNHEX(?)")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT LOWER(HEX(inv.machine_id)),
 inv.hostname,inv.os,inv.arch,inv.agent_version,inv.logical_cpus,inv.cpu_model,
 inv.memory_total_bytes,inv.disk_total_bytes,
 DATE_FORMAT(inv.sampled_at,'%Y-%m-%dT%H:%i:%s.%fZ'),
 DATE_FORMAT(inv.received_at,'%Y-%m-%dT%H:%i:%s.%fZ'),
 DATE_FORMAT(cs.sampled_at,'%Y-%m-%dT%H:%i:%s.%fZ'),cs.cpu_millis,cs.ram_bytes,cs.disk_bytes,cs.open_fds
 FROM machine_inventory inv
 LEFT JOIN capacity_samples cs ON cs.machine_id=inv.machine_id AND cs.sampled_at=(
   SELECT MAX(s2.sampled_at) FROM capacity_samples s2 WHERE s2.machine_id=inv.machine_id
 )
 WHERE inv.machine_id IN (SELECT id FROM machines WHERE org_id=UNHEX(?))
 AND inv.machine_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, sampledAt, receivedAt string
		var inv Inventory
		var capacitySampled sql.NullString
		var cpu, memory, disk, fds sql.NullInt64
		if err := rows.Scan(&id, &inv.Hostname, &inv.OS, &inv.Arch, &inv.AgentVersion,
			&inv.LogicalCPUs, &inv.CPUModel, &inv.MemoryTotalBytes, &inv.DiskTotalBytes,
			&sampledAt, &receivedAt, &capacitySampled, &cpu, &memory, &disk, &fds); err != nil {
			return err
		}
		inv.SampledAt, inv.ReceivedAt = sampledAt, receivedAt
		m := index[id]
		if m == nil || cpu.Int64 < 0 || memory.Int64 < 0 || disk.Int64 < 0 || fds.Int64 < 0 {
			continue
		}
		m.Inventory = &inv
		if capacitySampled.Valid {
			m.Capacity = &Capacity{SampledAt: capacitySampled.String, CPUMillis: uint64(cpu.Int64),
				MemoryUsedBytes: uint64(memory.Int64), DiskUsedBytes: uint64(disk.Int64), OpenFDs: uint64(fds.Int64)}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	moduleRows, err := s.db.QueryContext(ctx, `SELECT LOWER(HEX(machine_id)),module,reachable,ready,build_id,features,
 COALESCE(CAST(active_revision AS CHAR),''),COALESCE(LOWER(HEX(active_digest)),''),reason_code,last_probe_unix_ms,cdn_cache
 FROM machine_worker_health
 WHERE machine_id IN (SELECT id FROM machines WHERE org_id=UNHEX(?))
 AND machine_id IN (`+strings.Join(placeholders, ",")+`)
 ORDER BY machine_id,module`, args...)
	if err != nil {
		return err
	}
	defer moduleRows.Close()
	for moduleRows.Next() {
		var id, buildID, activeRevision, activeDigest, reason string
		var module uint16
		var reachable, ready bool
		var featuresRaw, cacheRaw []byte
		var lastProbe uint64
		if err := moduleRows.Scan(&id, &module, &reachable, &ready, &buildID, &featuresRaw,
			&activeRevision, &activeDigest, &reason, &lastProbe, &cacheRaw); err != nil {
			return err
		}
		machine := index[id]
		if machine == nil {
			continue
		}
		moduleName := ""
		switch module {
		case 2:
			moduleName = "routing"
		case 3:
			moduleName = "cdn"
		case 4:
			moduleName = "proxy"
		default:
			continue
		}
		var features []string
		if err := json.Unmarshal(featuresRaw, &features); err != nil {
			return err
		}
		// Dynamic binding and WireGuard key evidence is consumed by the
		// corresponding controllers and is not a general worker capability.
		features = slices.DeleteFunc(features, func(f string) bool {
			return strings.HasPrefix(f, policy.CDNBindPrefix) || strings.HasPrefix(f, netpolicy.PublicKeyFeature)
		})
		if features == nil {
			features = []string{}
		}
		var cache *CacheStats
		if module == 3 && len(cacheRaw) > 0 {
			if err := json.Unmarshal(cacheRaw, &cache); err != nil {
				return err
			}
		}
		machine.Modules = append(machine.Modules, ModuleHealth{
			CDNCache: cache,
			Module:   moduleName, Reachable: reachable, Ready: ready, BuildID: buildID,
			Features: features, ActiveRevision: activeRevision, ActiveContentSHA256: activeDigest,
			ReasonCode: reason, LastProbeUnixMs: lastProbe,
		})
	}
	return moduleRows.Err()
}

func (s *Service) MachineHistory(ctx context.Context, id string, limit int) ([]Capacity, error) {
	if !validID(id) {
		return nil, ErrInvalid
	}
	if limit <= 0 {
		limit = 120
	}
	if limit > 512 {
		limit = 512
	}
	var exists int
	err := s.db.QueryRowContext(ctx, "SELECT 1 FROM machines WHERE org_id=UNHEX(?) AND id=UNHEX(?)", scope, id).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DATE_FORMAT(sampled_at,'%Y-%m-%dT%H:%i:%s.%fZ'),
 cpu_millis,ram_bytes,disk_bytes,open_fds
 FROM capacity_samples WHERE machine_id=UNHEX(?)
 ORDER BY sampled_at DESC LIMIT ?`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Capacity, 0, limit)
	for rows.Next() {
		var item Capacity
		var cpu, ram, disk, fds int64
		if err := rows.Scan(&item.SampledAt, &cpu, &ram, &disk, &fds); err != nil {
			return nil, err
		}
		if cpu < 0 || ram < 0 || disk < 0 || fds < 0 {
			continue
		}
		item.CPUMillis = uint64(cpu)
		item.MemoryUsedBytes = uint64(ram)
		item.DiskUsedBytes = uint64(disk)
		item.OpenFDs = uint64(fds)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	return items, nil
}

func (s *Service) ProbeStatus(ctx context.Context, machine, job string) (ProbeStatus, error) {
	if !validID(machine) || !validID(job) {
		return ProbeStatus{}, ErrInvalid
	}
	var p ProbeStatus
	err := s.db.QueryRowContext(ctx, `SELECT LOWER(HEX(j.id)),
 CASE WHEN j.deadline<=UTC_TIMESTAMP(6) AND j.state IN ('queued','running') THEN IF(j.state='queued','cancelled','failed') ELSE j.state END,
 DATE_FORMAT(p.created_at,'%Y-%m-%dT%H:%i:%s.%fZ'),COALESCE(LOWER(HEX(p.receipt_id)),''),
 COALESCE(CAST(p.executed_under_epoch AS CHAR),''),COALESCE(DATE_FORMAT(p.received_at,'%Y-%m-%dT%H:%i:%s.%fZ'),'')
 FROM machine_probes p JOIN jobs j ON p.job_id=j.id JOIN machines m ON m.id=p.machine_id AND m.org_id=j.org_id
 WHERE j.org_id=UNHEX(?) AND j.id=UNHEX(?) AND p.machine_id=UNHEX(?)`, scope, job, machine).
		Scan(&p.ID, &p.State, &p.CreatedAt, &p.Receipt, &p.ExecutedUnder, &p.ReceivedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ProbeStatus{}, ErrNotFound
	}
	return p, err
}

// Use the same live session and credential checks as the paginated inventory.
type MachineSummary struct {
	Total           int  `json:"total"`
	Online          int  `json:"online"`
	Offline         int  `json:"offline"`
	Draining        int  `json:"draining"`
	Pending         int  `json:"pending"`
	Revoked         int  `json:"revoked"`
	ForwardAssigned bool `json:"forward_assigned"`
}

func (s *Service) Summary(ctx context.Context) (MachineSummary, error) {
	var out MachineSummary
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*),COUNT(IF(status='online',1,NULL)), COUNT(IF(status='unknown',1,NULL)),
 COUNT(IF(status='draining',1,NULL)),COUNT(IF(status IN ('created','enrolled'),1,NULL)),COUNT(IF(status='revoked',1,NULL)),
 EXISTS(SELECT 1 FROM forward_control f JOIN machines x ON f.machine_id=x.id WHERE f.id=1 AND x.org_id=UNHEX(?) AND x.lifecycle<>'revoked')
 FROM (SELECT `+effectiveState+` AS status`+machineScope+`) inventory`, scope, scope).
		Scan(&out.Total, &out.Online, &out.Offline, &out.Draining, &out.Pending, &out.Revoked, &out.ForwardAssigned)
	return out, err
}

// A machine operator can diagnose release drift without reading tenant
// identifiers, deployment contents, certificates or credentials.
type Deployment struct {
	ID      string `json:"id"`
	Module  string `json:"module"`
	Desired string `json:"desired_revision"`
	Active  string `json:"active_revision"`
	State   string `json:"state"`
}

func (s *Service) Deployments(ctx context.Context, machine, after string, limit int) ([]Deployment, error) {
	if !validID(machine) || (after != "" && !validID(after)) || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	var exists int
	err := s.db.QueryRowContext(ctx, "SELECT 1 FROM machines WHERE id=UNHEX(?) AND org_id=UNHEX(?)", machine, scope).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT LOWER(HEX(id)),CASE module WHEN 2 THEN 'routing' WHEN 3 THEN 'cdn' WHEN 4 THEN 'proxy' END,
 desired_rev,active_rev,state FROM assignments WHERE machine_id=UNHEX(?) AND org_id=UNHEX(?) AND retired_at IS NULL
 AND (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`, machine, scope, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Deployment, 0, limit+1)
	for rows.Next() {
		var d Deployment
		if err = rows.Scan(&d.ID, &d.Module, &d.Desired, &d.Active, &d.State); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
