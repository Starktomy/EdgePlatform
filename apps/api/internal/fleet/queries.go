package fleet

import (
	"context"
	"database/sql"
	"errors"
)

type Machine struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	FaultDomain  string `json:"fault_domain"`
	Lifecycle    string `json:"lifecycle"`
	Epoch        string `json:"session_epoch"`
	Owner        string `json:"owner_api,omitempty"`
	LeaseUntil   string `json:"lease_until,omitempty"`
	ForwardProxy bool   `json:"forward_proxy"`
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
const machineQuery = `SELECT LOWER(HEX(m.id)),m.name,m.fault_domain,
 CASE WHEN m.lifecycle='online' AND s.machine_id IS NULL THEN 'unknown' ELSE m.lifecycle END,m.session_epoch,
 COALESCE(LOWER(HEX(s.owner_api)),''),COALESCE(DATE_FORMAT(s.lease_until,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 EXISTS(SELECT 1 FROM forward_control f WHERE f.id=1 AND f.machine_id=m.id)
 FROM machines m LEFT JOIN machine_sessions s ON s.machine_id=m.id AND s.epoch=m.session_epoch
 AND s.lease_until>UTC_TIMESTAMP(6) AND m.lifecycle='online'
 AND EXISTS(SELECT 1 FROM machine_credentials c WHERE c.machine_id=m.id AND c.cert_digest=s.cert_digest
 AND c.auth_epoch=m.auth_epoch AND c.revoked_at IS NULL AND c.expires_at>UTC_TIMESTAMP(6))
 WHERE m.org_id=UNHEX(?)`

func readMachine(row interface{ Scan(...any) error }) (Machine, error) {
	var m Machine
	err := row.Scan(&m.ID, &m.Name, &m.FaultDomain, &m.Lifecycle, &m.Epoch, &m.Owner, &m.LeaseUntil, &m.ForwardProxy)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	return m, err
}

func (s *Service) Machines(ctx context.Context, after string, limit int) ([]Machine, error) {
	if limit <= 0 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	rows, err := s.db.QueryContext(ctx, machineQuery+" AND (?='' OR m.id>UNHEX(?)) ORDER BY m.id LIMIT ?", scope, after, after, limit+1)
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
	return items, rows.Err()
}
func (s *Service) Machine(ctx context.Context, id string) (Machine, error) {
	if !validID(id) {
		return Machine{}, ErrInvalid
	}
	return readMachine(s.db.QueryRowContext(ctx, machineQuery+" AND m.id=UNHEX(?)", scope, id))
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
