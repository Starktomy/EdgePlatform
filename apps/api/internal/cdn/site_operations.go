package cdn

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// SiteOperations selects an authorization path, never a pre-authorized identity.
// Every operation checks its caller and the site's ownership in the transaction.
type SiteOperations struct {
	service        *Service
	actor, project string
	staff          bool
}

func (s *Service) ProjectSites(actor, project string) SiteOperations {
	return SiteOperations{service: s, actor: actor, project: project}
}

func (s *Service) StaffSites(actor string) SiteOperations {
	return SiteOperations{service: s, actor: actor, staff: true}
}

func (op SiteOperations) authorize(ctx context.Context, tx *sql.Tx, site string, write bool) (string, access, error) {
	if !op.staff {
		a, err := authorizeProject(ctx, tx, op.actor, op.project, write)
		return op.project, a, err
	}
	if err := authorizeStaff(ctx, tx, op.actor, write); err != nil {
		return "", access{}, err
	}
	// Resolve the actual tenant before deriving job keys and audit scope.
	// Writers recheck ownership under the site lock after locking machines.
	var project string
	var a access
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(p.id)),LOWER(HEX(p.org_id)) FROM cdn_sites s
 JOIN projects p ON p.id=s.project_id WHERE s.id=UNHEX(?)`, site).Scan(&project, &a.orgID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return project, a, err
}

type CacheJob struct {
	ID         string         `json:"id"`
	Action     string         `json:"action"`
	Generation string         `json:"generation"`
	State      string         `json:"state"`
	Deadline   string         `json:"deadline"`
	Paths      []string       `json:"paths"`
	Targets    int            `json:"targets"`
	Completed  int            `json:"completed"`
	Failed     int            `json:"failed"`
	Replicas   []CacheReplica `json:"replicas"`
	expired    bool
}

type CacheReplica struct {
	MachineID   string `json:"machine_id"`
	Name        string `json:"name"`
	FaultDomain string `json:"fault_domain"`
	Revision    string `json:"revision"`
	State       string `json:"state"`
}

func (s *Service) AdminCacheJobs(ctx context.Context, actor, site, after string, limit int) ([]CacheJob, error) {
	if !validID(site) || after != "" && !validID(after) || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	project, _, err := s.StaffSites(actor).authorize(ctx, tx, site, false)
	if err != nil {
		return nil, err
	}
	// Deadlines are fixed at submission. Use job_id to break same-second ties
	// and keep a stable cursor when more jobs arrive between page requests.
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(j.id)),c.action_key,c.generation,j.state,
 DATE_FORMAT(j.deadline,'%Y-%m-%dT%H:%i:%s.%fZ'),c.paths,j.deadline<=UTC_TIMESTAMP(6)
 FROM cache_jobs c JOIN jobs j ON j.id=c.job_id
 LEFT JOIN cache_jobs anchor ON anchor.job_id=UNHEX(?) AND anchor.site_id=c.site_id
 WHERE c.site_id=UNHEX(?) AND j.project_id=UNHEX(?)
 AND (?='' OR c.deadline<anchor.deadline OR (c.deadline=anchor.deadline AND c.job_id<anchor.job_id))
 ORDER BY c.deadline DESC,c.job_id DESC LIMIT ?`, after, site, project, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CacheJob, 0, limit+1)
	ids := make([]string, 0, limit+1)
	index := make(map[string]int)
	for rows.Next() {
		var j CacheJob
		var paths []byte
		if err = rows.Scan(&j.ID, &j.Action, &j.Generation, &j.State, &j.Deadline, &paths, &j.expired); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(paths, &j.Paths); err != nil {
			return nil, err
		}
		if j.expired && (j.State == "running" || j.State == "queued") {
			j.State = "failed"
		}
		j.Replicas = []CacheReplica{}
		ids = append(ids, j.ID)
		index[j.ID] = len(out)
		out = append(out, j)
	}
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	// Query the original assignment targets, even if the site has moved since
	// submission. Keep large path lists out of the join with replicas.
	params, args := idParameters(ids)
	targets, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(t.job_id)),LOWER(HEX(m.id)),m.name,m.fault_domain,t.revision,t.state
 FROM cache_job_targets t JOIN assignments a ON a.id=t.assignment_id JOIN machines m ON m.id=a.machine_id
 WHERE t.job_id IN (`+params+`) ORDER BY t.job_id,m.fault_domain,m.name,m.id`, args...)
	if err != nil {
		return nil, err
	}
	defer targets.Close()
	for targets.Next() {
		var id string
		var item CacheReplica
		if err := targets.Scan(&id, &item.MachineID, &item.Name, &item.FaultDomain, &item.Revision, &item.State); err != nil {
			return nil, err
		}
		job := &out[index[id]]
		if item.State == "running" && job.expired {
			item.State = "timeout"
		}
		switch item.State {
		case "completed":
			job.Completed++
		case "failed", "timeout":
			job.Failed++
		}
		job.Replicas = append(job.Replicas, item)
		job.Targets++
	}
	return out, targets.Err()
}

// Grant is the limited view used to choose the owner of a new managed site.
// Do not expose customer credentials or billing details to CDN operators.
type Grant struct {
	ID         string `json:"id"`
	Project    string `json:"project_id"`
	Name       string `json:"project_name"`
	Product    string `json:"product"`
	ValidUntil string `json:"valid_until"`
}

func (s *Service) AdminGrants(ctx context.Context, actor, search, after string, limit int) ([]Grant, error) {
	if !utf8.ValidString(search) || utf8.RuneCountInString(search) > 256 || after != "" && !validID(after) || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(e.id)),LOWER(HEX(p.id)),p.name,product.name,
 DATE_FORMAT(c.valid_until,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 JOIN projects p ON p.id=e.project_id JOIN plan_versions v ON v.id=e.plan_version
 JOIN products product ON product.id=v.product_id
 WHERE e.kind='cdn' AND e.state='active' AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6)
 AND (?='' OR INSTR(LOWER(p.name),LOWER(?)) OR INSTR(HEX(p.id),UPPER(?)) OR INSTR(HEX(e.id),UPPER(?)))
 AND (?='' OR e.id>UNHEX(?)) ORDER BY e.id LIMIT ?`, search, search, search, search, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Grant, 0, limit+1)
	for rows.Next() {
		var item Grant
		if err = rows.Scan(&item.ID, &item.Project, &item.Name, &item.Product, &item.ValidUntil); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (op SiteOperations) authorizeCreate(ctx context.Context, tx *sql.Tx, entitlement string) (string, access, error) {
	if !op.staff {
		a, err := authorizeProject(ctx, tx, op.actor, op.project, true)
		return op.project, a, err
	}
	if err := authorizeStaff(ctx, tx, op.actor, true); err != nil {
		return "", access{}, err
	}
	var project string
	var a access
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(p.id)),LOWER(HEX(p.org_id)) FROM entitlements e
 JOIN projects p ON p.id=e.project_id WHERE e.id=UNHEX(?) AND e.kind='cdn' FOR UPDATE`, entitlement).Scan(&project, &a.orgID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return project, a, err
}
