package cdn

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/metering"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

func (f *fixture) latestVersion(siteID string) Version {
	f.t.Helper()
	versions, err := f.svc.VersionsPage(f.ctx, f.actor, f.project, siteID, "", 100)
	if err != nil || len(versions) == 0 {
		f.t.Fatalf("versions: %+v %v", versions, err)
	}
	return versions[len(versions)-1]
}

func (f *fixture) latestReleaseRevision(machine string) uint64 {
	f.t.Helper()
	var revision uint64
	if err := f.db.QueryRowContext(f.ctx, `SELECT revision FROM cdn_releases
 WHERE machine_id=UNHEX(?) ORDER BY revision DESC LIMIT 1`, machine).Scan(&revision); err != nil {
		f.t.Fatal(err)
	}
	return revision
}

func (f *fixture) verifyLatestRelease(machine string) {
	f.t.Helper()
	revision := f.latestReleaseRevision(machine)
	f.exec(`UPDATE cdn_releases SET verified=1,executed_under_epoch=1,received_at=UTC_TIMESTAMP(6)
 WHERE machine_id=UNHEX(?) AND revision=?`, machine, revision)
}

func (f *fixture) releaseManifest(machine string, revision uint64) *artifact.CDNPlan {
	f.t.Helper()
	var raw []byte
	if err := f.db.QueryRowContext(f.ctx, `SELECT cdn_manifest FROM cdn_releases
 WHERE machine_id=UNHEX(?) AND revision=?`, machine, revision).Scan(&raw); err != nil {
		f.t.Fatal(err)
	}
	var manifest artifact.Manifest
	if err := proto.Unmarshal(raw, &manifest); err != nil || manifest.GetCdn() == nil {
		f.t.Fatalf("manifest: %+v %v", &manifest, err)
	}
	return manifest.GetCdn()
}

func planSite(plan *artifact.CDNPlan, siteID string) *artifact.Site {
	for _, site := range plan.Sites {
		if hex.EncodeToString(site.Id) == siteID {
			return site
		}
	}
	return nil
}

func TestCustomerPublishMergesSnapshotsAndWaitsForReceipts(t *testing.T) {
	f := newFixture(t)
	certificate := f.certificate("customer-publish-certificate")
	primary := f.machine("cdn-customer-primary", "enrolled", `["cdn_https_v1"]`)
	secondary := f.machine("cdn-customer-secondary", "enrolled", `["cdn_https_v1"]`)
	site := f.verifiedSite("customer-publish-site", "publish.example", origin(18092))
	other := f.verifiedSite("customer-publish-other", "other-site.example", origin(18093))
	f.place("customer-primary-place", site.Site.ID, primary, certificate.SHA256, "0")
	f.place("customer-other-place", other.Site.ID, primary, certificate.SHA256, "0")
	if _, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, primary, "customer-initial-primary", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Replicate(WithRequestID(f.ctx, mustID(t)), f.staff, site.Site.ID, "customer-replica", ReplicaInput{
		MachineID: secondary, CertificateSHA256: certificate.SHA256, Listen: "127.0.0.1:444",
		PublicCacheTTLSeconds: 120, DeniedPaths: []string{"/private"}, ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}

	// A pending draft on another site must not be promoted by this customer's release.
	otherNow, err := f.svc.GetSite(f.ctx, f.actor, f.project, other.Site.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.UpdateOrigins(f.ctx, f.actor, f.project, other.Site.ID, "other-draft-origin", otherNow.Revision, origin(18096)); err != nil {
		t.Fatal(err)
	}
	current, err := f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil {
		t.Fatal(err)
	}
	version := f.latestVersion(site.Site.ID)
	job, err := f.svc.PublishSite(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID,
		"customer-publish", current.Revision, version.Digest)
	if err != nil || job.ID == "" || job.State != "running" {
		t.Fatalf("publish job = %+v, %v", job, err)
	}
	if f.latestReleaseRevision(primary) != 2 || f.latestReleaseRevision(secondary) != 2 {
		t.Fatal("customer publish did not create one receipt-backed release per placement")
	}
	primaryPlan := f.releaseManifest(primary, 2)
	otherPublished := planSite(primaryPlan, other.Site.ID)
	if otherPublished == nil || otherPublished.Revision != 2 {
		t.Fatalf("other site draft promoted: %+v", otherPublished)
	}
	published := planSite(primaryPlan, site.Site.ID)
	if published == nil || strconv.FormatUint(published.Revision, 10) != current.Revision {
		t.Fatalf("published site = %+v", published)
	}

	replay, err := f.svc.PublishSite(f.ctx, f.actor, f.project, site.Site.ID,
		"customer-publish", current.Revision, version.Digest)
	if err != nil || replay.ID != job.ID || f.latestReleaseRevision(primary) != 2 {
		t.Fatalf("publish replay = %+v %v", replay, err)
	}
	f.verifyLatestRelease(primary)
	f.verifyLatestRelease(secondary)
	replay, err = f.svc.PublishSite(f.ctx, f.actor, f.project, site.Site.ID,
		"customer-publish", current.Revision, version.Digest)
	if err != nil || replay.ID != job.ID || replay.State != "completed" {
		t.Fatalf("receipt-backed publish replay = %+v %v", replay, err)
	}
	status, err := f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || status.State != "verified" {
		t.Fatalf("deployment after receipts = %+v %v", status, err)
	}
	// A later publish clears older manifest blobs. The original job must still
	// resolve its exact cdn_releases receipt rows after that compaction.
	latest, _ := f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if _, err = f.svc.UpdateOrigins(f.ctx, f.actor, f.project, site.Site.ID, "customer-next-origin", latest.Revision, origin(18094)); err != nil {
		t.Fatal(err)
	}
	next := f.latestVersion(site.Site.ID)
	if _, err = f.svc.PublishSite(f.ctx, f.actor, f.project, site.Site.ID, "customer-publish-next", next.Revision, next.Digest); err != nil {
		t.Fatal(err)
	}
	replay, err = f.svc.PublishSite(f.ctx, f.actor, f.project, site.Site.ID,
		"customer-publish", current.Revision, version.Digest)
	if err != nil || replay.ID != job.ID || replay.State != "completed" {
		t.Fatalf("historical receipt replay = %+v %v", replay, err)
	}
}

func TestCustomerRollbackClonesImmutableSnapshot(t *testing.T) {
	f := newFixture(t)
	certificate := f.certificate("rollback-certificate")
	machine := f.machine("cdn-rollback", "enrolled", `["cdn_https_v1"]`)
	site := f.verifiedSite("rollback-site", "rollback.example", origin(18092))
	f.place("rollback-place", site.Site.ID, machine, certificate.SHA256, "0")
	if _, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, "rollback-initial", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	firstPolicy, err := f.svc.CreateWAFPolicy(WithRequestID(f.ctx, mustID(t)), f.staff, "rollback-waf-one",
		"rollback one", "enforce", []RuleInput{{Priority: 10, Kind: "path_prefix", Expression: "/private", Action: "block"}})
	if err != nil {
		t.Fatal(err)
	}
	current, _ := f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if _, err = f.svc.PutSiteWAF(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID,
		"rollback-bind-one", current.Revision, firstPolicy.ID, "enforce"); err != nil {
		t.Fatal(err)
	}
	target := f.latestVersion(site.Site.ID)
	current, _ = f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if _, err = f.svc.PublishSite(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID,
		"rollback-publish-target", current.Revision, target.Digest); err != nil {
		t.Fatal(err)
	}

	secondPolicy, err := f.svc.CreateWAFPolicy(WithRequestID(f.ctx, mustID(t)), f.staff, "rollback-waf-two",
		"rollback two", "observe", []RuleInput{{Priority: 10, Kind: "query_pair", Expression: "block=1", Action: "log"}})
	if err != nil {
		t.Fatal(err)
	}
	current, _ = f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if _, err = f.svc.UpdateOrigins(f.ctx, f.actor, f.project, site.Site.ID, "rollback-change-origin", current.Revision, origin(18097)); err != nil {
		t.Fatal(err)
	}
	current, _ = f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if _, err = f.svc.PutSiteWAF(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID,
		"rollback-bind-two", current.Revision, secondPolicy.ID, "observe"); err != nil {
		t.Fatal(err)
	}
	draft := f.latestVersion(site.Site.ID)
	current, _ = f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if _, err = f.svc.PublishSite(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID,
		"rollback-publish-current", current.Revision, draft.Digest); err != nil {
		t.Fatal(err)
	}
	beforeReleases := f.latestReleaseRevision(machine)
	job, err := f.svc.RollbackSite(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID,
		"rollback-run", target.Revision)
	if err != nil || job.State != "running" {
		t.Fatalf("rollback job = %+v %v", job, err)
	}
	after, err := f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || after.Revision != "6" || after.Origins[0].Port != 18092 {
		t.Fatalf("rolled back site = %+v %v", after, err)
	}
	var policy string
	if err = f.db.QueryRowContext(f.ctx, `SELECT LOWER(HEX(w.policy_id)) FROM cdn_sites s
 JOIN site_versions v ON v.id=s.config_ref JOIN waf_bindings w ON w.version_id=v.id
 WHERE s.id=UNHEX(?)`, site.Site.ID).Scan(&policy); err != nil || policy != firstPolicy.ID {
		t.Fatalf("rollback WAF policy = %q, %v", policy, err)
	}
	if revision := f.latestReleaseRevision(machine); revision != beforeReleases+1 {
		t.Fatalf("rollback release revision = %d, want %d", revision, beforeReleases+1)
	}
	rolledBack := planSite(f.releaseManifest(machine, beforeReleases+1), site.Site.ID)
	if rolledBack == nil || rolledBack.Revision != 6 || rolledBack.Origins[0].Port != 18092 {
		t.Fatalf("rolled back manifest = %+v", rolledBack)
	}
	replay, err := f.svc.RollbackSite(f.ctx, f.actor, f.project, site.Site.ID, "rollback-run", target.Revision)
	if err != nil || replay.ID != job.ID || f.latestReleaseRevision(machine) != beforeReleases+1 {
		t.Fatalf("rollback replay = %+v %v", replay, err)
	}
	if _, err = f.svc.RollbackSite(f.ctx, f.actor, f.project, site.Site.ID, "rollback-current", after.Revision); !errors.Is(err, ErrConflict) {
		t.Fatalf("rollback to current accepted: %v", err)
	}
}

func TestPrefetchCreatesReceiptTargetedCacheJob(t *testing.T) {
	f := newFixture(t)
	certificate := f.certificate("prefetch-certificate")
	primary := f.machine("cdn-prefetch-primary", "enrolled", `["cdn_https_v1"]`)
	secondary := f.machine("cdn-prefetch-secondary", "enrolled", `["cdn_https_v1"]`)
	site := f.verifiedSite("prefetch-site", "prefetch.example", origin(18092))
	f.place("prefetch-primary-place", site.Site.ID, primary, certificate.SHA256, "0")
	if _, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, primary, "prefetch-initial", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Replicate(WithRequestID(f.ctx, mustID(t)), f.staff, site.Site.ID, "prefetch-replica", ReplicaInput{
		MachineID: secondary, CertificateSHA256: certificate.SHA256, Listen: "127.0.0.1:444",
		PublicCacheTTLSeconds: 120, DeniedPaths: []string{"/private"}, ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	f.verifyLatestRelease(primary)
	f.verifyLatestRelease(secondary)
	job, err := f.svc.Prefetch(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID, "prefetch-job",
		[]string{"/index.html", "/assets/app.js", "/index.html"})
	if err != nil || job.ID == "" || job.State != "running" {
		t.Fatalf("prefetch job = %+v %v", job, err)
	}
	var pathsRaw []byte
	var generation uint64
	if err = f.db.QueryRowContext(f.ctx, `SELECT paths,generation FROM cache_jobs WHERE action_key='prefetch'`).Scan(&pathsRaw, &generation); err != nil {
		t.Fatal(err)
	}
	var paths []string
	if json.Unmarshal(pathsRaw, &paths) != nil || len(paths) != 2 || paths[0] != "/assets/app.js" || paths[1] != "/index.html" || generation != 1 {
		t.Fatalf("prefetch cache job = %s generation=%d", pathsRaw, generation)
	}
	f.count(2, `SELECT COUNT(*) FROM cache_job_targets t JOIN cache_jobs c ON c.job_id=t.job_id
 WHERE c.action_key='prefetch' AND t.revision=2 AND t.state='running'`)
	for _, machine := range []string{primary, secondary} {
		plan := f.releaseManifest(machine, f.latestReleaseRevision(machine))
		published := planSite(plan, site.Site.ID)
		if published == nil || published.Backend != nil || len(published.Origins) == 0 || len(published.Prefetches) != 1 || published.Prefetches[0].Generation != 1 ||
			strings.Join(published.Prefetches[0].Paths, ",") != "/assets/app.js,/index.html" {
			t.Fatalf("prefetch snapshot = %+v", published)
		}
	}
	f.exec(`UPDATE cache_job_targets t JOIN assignments a ON a.id=t.assignment_id SET t.state='completed'
 WHERE t.job_id=UNHEX(?) AND a.machine_id=UNHEX(?)`, job.ID, primary)
	for _, machine := range []string{primary, secondary} {
		if _, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, "repeat-"+machine, ReleaseInput{
			Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
		}); err != nil {
			t.Fatal(err)
		}
		sitePlan := planSite(f.releaseManifest(machine, f.latestReleaseRevision(machine)), site.Site.ID)
		if sitePlan == nil || (machine == primary && len(sitePlan.Prefetches) != 0) || (machine == secondary && len(sitePlan.Prefetches) != 1) {
			t.Fatal("snapshot replayed a completed target or dropped a pending one")
		}
	}
	replay, err := f.svc.Prefetch(f.ctx, f.actor, f.project, site.Site.ID, "prefetch-job",
		[]string{"/assets/app.js", "/index.html"})
	if err != nil || replay.ID != job.ID {
		t.Fatalf("prefetch replay = %+v %v", replay, err)
	}
	f.count(1, `SELECT COUNT(*) FROM cache_jobs WHERE action_key='prefetch'`)
	if _, err = f.svc.Prefetch(f.ctx, f.actor, f.project, site.Site.ID, "prefetch-job", []string{"/other"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("prefetch key reuse = %v", err)
	}
	if _, err = f.svc.Prefetch(f.ctx, f.actor, f.project, site.Site.ID, "prefetch-wildcard", []string{"/assets/*"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("prefetch wildcard accepted: %v", err)
	}
}

func TestSiteAnalyticsAndAccessRecordsUseProjectScope(t *testing.T) {
	f := newFixture(t)
	certificate := f.certificate("analytics-certificate")
	machine := f.machine("cdn-analytics", "enrolled", `["cdn_https_v1"]`)
	site := f.verifiedSite("analytics-site", "analytics.example", origin(18092))
	f.place("analytics-place", site.Site.ID, machine, certificate.SHA256, "0")
	if _, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, "analytics-initial", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	certificates, err := f.svc.SiteCertificates(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || len(certificates) != 1 || certificates[0].SHA256 != certificate.SHA256 {
		t.Fatalf("site certificates = %+v %v", certificates, err)
	}
	var assignment string
	if err := f.db.QueryRowContext(f.ctx, `SELECT LOWER(HEX(assignment_id)) FROM cdn_releases
 WHERE machine_id=UNHEX(?) ORDER BY revision DESC LIMIT 1`, machine).Scan(&assignment); err != nil {
		t.Fatal(err)
	}
	pool, period, batch, epoch := mustID(t), mustID(t), mustID(t), mustID(t)
	f.exec(`INSERT INTO quota_pools(id,project_id,metric,unit_key,policy_digest) VALUES(UNHEX(?),UNHEX(?),'cdn_delivery','bytes',?)`,
		pool, f.project, mustDigest())
	f.exec(`INSERT INTO quota_periods(id,pool_id,project_id,metric,start_at,end_at,ceiling,outstanding,consumed)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'cdn_delivery',UTC_TIMESTAMP(6)-INTERVAL 1 HOUR,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,10000,0,123)`,
		period, pool, f.project)
	f.exec(`INSERT INTO quota_members(project_id,entitlement_id,period_id) VALUES(UNHEX(?),UNHEX(?),UNHEX(?))`,
		f.project, f.cdnRight, period)
	now := time.Now().UnixMilli()
	f.exec(`INSERT INTO usage_batches(id,assignment_id,meter_epoch,seq,envelope_digest,policy_revision,start_ms,end_ms,accepted_at,settled_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),1,?,1,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, batch, assignment, epoch, mustDigest(), now-1000, now)
	f.exec(`INSERT INTO usage_lines(batch_id,line_no,project_id,entitlement_id,resource_id,period_id,metric,upload_bytes,download_bytes,raw_quantity,billed_units,assignment_id)
 VALUES(UNHEX(?),0,UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),'cdn_delivery',0,123,123,123,UNHEX(?))`,
		batch, f.project, f.cdnRight, site.Site.ID, period, assignment)

	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = metering.IndexUsageBatch(f.ctx, tx, mustBytes16(batch)); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}

	items, err := f.svc.SiteAnalytics(f.ctx, f.actor, f.project, site.Site.ID, "", 10)
	if err != nil || len(items) != 1 || items[0].Metric != "cdn_delivery" || items[0].Unit != "bytes" ||
		items[0].Raw != "123" || items[0].Billed != "123" || items[0].SampledAt == "" {
		t.Fatalf("site analytics = %+v %v", items, err)
	}
	if items, err = f.svc.SiteAnalytics(f.ctx, f.reader, f.project, site.Site.ID, "", 10); err != nil || len(items) != 1 {
		t.Fatalf("reader analytics = %+v %v", items, err)
	}
	if _, err = f.svc.SiteAnalytics(f.ctx, f.otherActor, f.project, site.Site.ID, "", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant analytics = %v", err)
	}
	adminItems, err := f.svc.AdminSiteAnalytics(f.ctx, f.staff, site.Site.ID, "", 10)
	if err != nil || len(adminItems) != 1 {
		t.Fatalf("staff analytics = %+v %v", adminItems, err)
	}
	finance, _ := f.addStaff("finance")
	if _, err = f.svc.AdminSiteAnalytics(f.ctx, finance, site.Site.ID, "", 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("finance analytics = %v", err)
	}
	// An exact cursor boundary must be excluded on the next page.
	if items[0].Cursor == "" {
		t.Fatal("missing site cursor")
	}
	next, err := f.svc.SiteAnalytics(f.ctx, f.actor, f.project, site.Site.ID, items[0].Cursor, 1)
	if err != nil || len(next) != 0 {
		t.Fatalf("duplicate site usage page %+v %v", next, err)
	}
	if _, err = f.svc.SiteAnalytics(f.ctx, f.actor, f.project, site.Site.ID, "bad", 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid usage cursor %v", err)
	}
	if empty, err := f.svc.AdminSiteCacheSummary(f.ctx, f.staff, site.Site.ID); err != nil || empty != (SiteCacheSummary{}) {
		t.Fatalf("empty cache summary %+v %v", empty, err)
	}
	accessBatch := mustID(t)
	accessNow := time.Now().UTC()
	f.exec(`INSERT INTO cdn_access_batches
 (batch_id,machine_id,assignment_id,site_id,sequence,range_from,range_to,payload_sha256,policy_revision,received_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),1,?,?,?,1,UTC_TIMESTAMP(6))`, accessBatch, machine,
		assignment, site.Site.ID, accessNow.Add(-time.Second), accessNow, mustDigest())
	for index, path := range []string{"/asset-a", "/asset-b"} {
		f.exec(`INSERT INTO cdn_access_logs
 (batch_id,ordinal,request_id,sampled_at,status,method,path,delivered_bytes,cache_state,duration_ms)
 VALUES(UNHEX(?),?,UNHEX(?),?,200,'GET',?,123,'HIT',9)`, accessBatch, index, mustID(t), accessNow, []byte(path))
	}

	summary, err := f.svc.AdminSiteCacheSummary(f.ctx, f.staff, site.Site.ID)
	if err != nil || summary != (SiteCacheSummary{TotalRequests: 2, HitRequests: 2, TotalBytes: 246, HitBytes: 246}) {
		t.Fatalf("cache counts %+v %v", summary, err)
	}
	f.exec(`INSERT INTO cdn_access_hours(site_id,hour_start,cache_state,requests,delivered_bytes)
VALUES (UNHEX(?), DATE_FORMAT(UTC_TIMESTAMP()-INTERVAL 1 HOUR,'%Y-%m-%d %H:00:00'),'MISS',2,201),
(UNHEX(?),DATE_FORMAT(UTC_TIMESTAMP()-INTERVAL 2 HOUR,'%Y-%m-%d %H:00:00'),'BYPASS',1,10)`, site.Site.ID, site.Site.ID)
	summary, err = f.svc.AdminSiteCacheSummary(f.ctx, f.staff, site.Site.ID)
	if err != nil || summary != (SiteCacheSummary{TotalRequests: 5, HitRequests: 2, MissRequests: 2, BypassRequests: 1, TotalBytes: 457, HitBytes: 246, MissBytes: 201, BypassBytes: 10}) {
		t.Fatalf("all cache states %+v %v", summary, err)
	}
	records, err := f.svc.SiteAccessLogs(f.ctx, f.actor, f.project, site.Site.ID, 0, 10)
	if err != nil || len(records) != 2 || records[0].Status != 200 || records[0].RequestID == "" ||
		!strings.HasPrefix(records[0].Path, "/asset") || records[0].Cache != "HIT" {
		t.Fatalf("site access records = %+v %v", records, err)
	}
	if _, err = f.svc.SiteAccessLogs(f.ctx, f.otherActor, f.project, site.Site.ID, 0, 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant access records = %v", err)
	}
	if _, err = f.svc.AdminSiteAccessLogs(f.ctx, finance, site.Site.ID, 0, 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("finance access records = %v", err)
	}
	policy, err := f.svc.CreateWAFPolicy(WithRequestID(f.ctx, mustID(t)), f.staff, "observed", "observed", "observe", []RuleInput{{Priority: 0, Kind: "path_prefix", Expression: "/asset", Action: "log"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range records {
		f.exec(`INSERT INTO cdn_waf_events(request_id,priority,site_id,policy_id,sampled_at,decision) VALUES(UNHEX(?),0,UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6),'observe')`, row.RequestID, site.Site.ID, policy.ID)
	}
	stats, err := f.svc.WAFStats(f.ctx, f.actor, f.project, site.Site.ID, 0, 10)
	if err != nil || len(stats) != 1 || stats[0].Hits != 2 || stats[0].PolicyID != policy.ID {
		t.Fatal(stats, err)
	}
	f.exec("UPDATE cdn_waf_events SET sampled_at=UTC_TIMESTAMP(6)-INTERVAL 25 HOUR WHERE request_id=UNHEX(?)", records[0].RequestID)
	stats, err = f.svc.WAFStats(f.ctx, f.staff, "", site.Site.ID, 0, 10)
	if err != nil || len(stats) != 1 || stats[0].Hits != 1 {
		t.Fatal(stats, err)
	}
	events, err := f.svc.WAFEvents(f.ctx, f.actor, f.project, site.Site.ID, 1, 1)
	if err != nil || len(events) != 1 || events[0].RequestID != records[0].RequestID {
		t.Fatal(events, err)
	}
	if _, err := f.svc.WAFEvents(f.ctx, f.otherActor, f.project, site.Site.ID, 0, 10); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := f.svc.WAFStats(f.ctx, finance, "", site.Site.ID, 0, 10); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}

}

func TestWAFPolicyQueriesAndBindingScope(t *testing.T) {
	f := newFixture(t)
	policy, err := f.svc.CreateWAFPolicy(WithRequestID(f.ctx, mustID(t)), f.staff, "waf-query-policy", "edge query", "enforce",
		[]RuleInput{{Priority: 10, Kind: "path_prefix", Expression: "/private", Action: "block"}})
	if err != nil {
		t.Fatal(err)
	}
	items, err := f.svc.ProjectWAFPoliciesPage(f.ctx, f.actor, f.project, "", 10)
	if err != nil || len(items) != 1 || items[0].ID != policy.ID || items[0].Name != "edge query" {
		t.Fatalf("project WAF policies = %+v %v", items, err)
	}
	if _, err = f.svc.ProjectWAFPoliciesPage(f.ctx, f.otherActor, f.project, "", 10); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-tenant WAF policies = %v", err)
	}
	admin, err := f.svc.AdminWAFPoliciesPage(f.ctx, f.staff, "", 10)
	if err != nil || len(admin) != 1 || admin[0].ID != policy.ID {
		t.Fatalf("admin WAF policies = %+v %v", admin, err)
	}
	finance, _ := f.addStaff("finance")
	if _, err = f.svc.AdminWAFPoliciesPage(f.ctx, finance, "", 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("finance WAF policies = %v", err)
	}
	site := f.verifiedSite("waf-query-site", "waf-query.example", origin(18092))
	if _, err = f.svc.GetSiteWAF(f.ctx, f.actor, f.project, site.Site.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unbound WAF = %v", err)
	}
	current, _ := f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if _, err = f.svc.PutSiteWAF(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID,
		"waf-query-bind", current.Revision, policy.ID, "observe"); err != nil {
		t.Fatal(err)
	}
	binding, err := f.svc.GetSiteWAF(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || binding.PolicyID != policy.ID || binding.Mode != "observe" {
		t.Fatalf("customer WAF binding = %+v %v", binding, err)
	}
	adminBinding, err := f.svc.AdminSiteWAF(f.ctx, f.staff, site.Site.ID)
	if err != nil || adminBinding.PolicyID != policy.ID {
		t.Fatalf("staff WAF binding = %+v %v", adminBinding, err)
	}
}
