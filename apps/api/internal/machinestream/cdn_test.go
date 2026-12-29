package machinestream

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestCDNReleaseFencingAndReplay(t *testing.T) {
	f := newFixture(t)
	release := func(base uint64) (uint64, error) {
		plan := &artifact.CDNPlan{Listeners: []*artifact.Listener{{Address: []byte{127, 0, 0, 1}, Port: 443, Transport: artifact.Listener_TCP}}}
		return PublishDevelopmentCDN(f.ctx, f.db, f.machine, base, plan, time.Now().Add(time.Hour))
	}
	replica := func() (*Service, *session) {
		s := New(f.db, random(16), nil, 2*time.Second, 30*time.Second)
		c, err := s.acquire(f.ctx, f.machine, f.cert)
		must(t, err)
		c.cdn = true
		return s, c
	}
	rev, err := release(0)
	must(t, err)
	if _, err := release(0); err == nil {
		t.Fatal("stale publish overwrote current version")
	}
	s, c := replica()
	c.proxyPending = &pb.Instruction{ExecuteBeforeUnix: time.Now().Unix() + 30}
	frame, err := s.nextTask(f.ctx, c)
	must(t, err)
	first := frame.GetInstruction()
	if first == nil || first.Desired.Revision != rev || first.Desired.Target.Module != pb.Module_CDN ||
		bytes.Equal(first.Desired.Target.AssignmentId, c.machine) {
		t.Fatal("bad CDN target")
	}
	req := &pb.ArtifactRequest{ArtifactId: first.ArtifactId, Session: c.wire, Target: first.Desired.Target}
	data, err := s.CDNArtifact(f.ctx, c.machine, c.cert, req)
	must(t, err)
	digest := sha256.Sum256(data)
	if !bytes.Equal(digest[:], first.ArtifactSha256) {
		t.Fatal("wrong artifact digest")
	}
	wrong := proto.Clone(req).(*pb.ArtifactRequest)
	wrong.Target.AssignmentId = random(16)
	if _, err = s.CDNArtifact(f.ctx, c.machine, c.cert, wrong); status.Code(err) != codes.NotFound {
		t.Fatal("wrong assignment accepted")
	}
	if _, err = s.CDNArtifact(f.ctx, c.machine, random(32), req); status.Code(err) != codes.NotFound {
		t.Fatal("wrong certificate accepted")
	}
	next, session := replica()
	if _, err = s.CDNArtifact(f.ctx, c.machine, c.cert, req); status.Code(err) != codes.NotFound {
		t.Fatal("expired owner still served release")
	}
	receipt := &pb.Result{ReceiptId: random(16), OperationId: first.OperationId, Requested: first.Desired, Active: first.Desired,
		State: pb.ResultState_VERIFIED, EvidenceSha256: first.Desired.ContentSha256, ExecutedUnderEpoch: c.wire.Epoch, CoordinatorEpoch: first.CoordinatorEpoch}
	acknowledge := func(r *pb.Result, want pb.Disposition) {
		t.Helper()
		ack, err := next.cdnReceipt(f.ctx, session, r)
		must(t, err)
		if got := ack.GetReceiptAck().GetDisposition(); got != want {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	invalid := proto.Clone(receipt).(*pb.Result)
	invalid.EvidenceSha256 = nil
	acknowledge(invalid, pb.Disposition_QUARANTINE)
	f.count(0, "SELECT active_rev FROM assignments WHERE module=3")
	acknowledge(receipt, pb.Disposition_STORED)
	acknowledge(receipt, pb.Disposition_DUPLICATE)
	f.count(1, "SELECT active_rev FROM assignments WHERE module=3")
	replay, err := nextInstruction(next, f, session)
	must(t, err)
	if !proto.Equal(first, replay) {
		t.Fatal("reconnect mutated instruction")
	}
	_, err = release(rev)
	must(t, err)
	req.Session = session.wire
	if _, err = next.CDNArtifact(f.ctx, c.machine, c.cert, req); status.Code(err) != codes.NotFound {
		t.Fatal("obsolete release downloadable")
	}
	acknowledge(receipt, pb.Disposition_DUPLICATE)
	f.count(1, "SELECT active_rev FROM assignments WHERE module=3")
	second, err := nextInstruction(next, f, session)
	must(t, err)
	if second == nil || second.Desired.Revision != 2 {
		t.Fatal("missing next release")
	}
	conflict := &pb.Result{ReceiptId: receipt.ReceiptId, OperationId: second.OperationId, Requested: second.Desired, Active: second.Desired,
		State: pb.ResultState_VERIFIED, EvidenceSha256: second.Desired.ContentSha256, ExecutedUnderEpoch: session.wire.Epoch, CoordinatorEpoch: second.CoordinatorEpoch}
	acknowledge(conflict, pb.Disposition_QUARANTINE)
	f.count(1, "SELECT active_rev FROM assignments WHERE module=3")
	conflict.ReceiptId = random(16)
	acknowledge(conflict, pb.Disposition_STORED)
	f.count(2, "SELECT active_rev FROM assignments WHERE module=3")
}

func TestPrefetchReceiptMustCoverThePublishedManifest(t *testing.T) {
	job := random(16)
	manifest := &artifact.Manifest{Payload: &artifact.Manifest_Cdn{Cdn: &artifact.CDNPlan{Sites: []*artifact.Site{{
		Prefetches: []*artifact.PrefetchRule{{JobId: job, Generation: 1, Paths: []string{"/index.html"}}},
	}}}}}
	raw, err := proto.Marshal(manifest)
	must(t, err)
	result := &pb.Result{State: pb.ResultState_VERIFIED}
	if validPrefetchReceipt(result, raw) {
		t.Fatal("verified receipt omitted the active prefetch job")
	}
	result.Prefetches = []*pb.PrefetchResult{{JobId: job, Completed: false, ErrorCode: "prefetch_failed"}}
	if !validPrefetchReceipt(result, raw) {
		t.Fatal("independent prefetch failure rejected")
	}
	result.Prefetches[0].JobId = random(16)
	if validPrefetchReceipt(result, raw) {
		t.Fatal("receipt reported a job outside the manifest")
	}
}

func TestBlockedCDNReplayDoesNotInterruptMachineSession(t *testing.T) {
	for _, active := range []bool{false, true} {
		name := "pending"
		if active {
			name = "verified"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			s := New(f.db, random(16), nil, 2*time.Second, 30*time.Second)
			plan := &artifact.CDNPlan{Listeners: []*artifact.Listener{{Address: []byte{127, 0, 0, 1}, Port: 443, Transport: artifact.Listener_TCP}}}
			_, err := PublishCDNRelease(f.ctx, f.db, f.machine, 0, plan, time.Now().Add(time.Hour))
			must(t, err)
			c, err := s.acquire(f.ctx, f.machine, f.cert)
			must(t, err)
			c.cdn = true
			first, err := s.nextCDNRelease(f.ctx, c)
			must(t, err)
			receipt := &pb.Result{ReceiptId: random(16), OperationId: first.OperationId,
				Requested: first.Desired, Active: first.Desired, State: pb.ResultState_VERIFIED,
				EvidenceSha256: first.Desired.ContentSha256, ExecutedUnderEpoch: c.wire.Epoch, CoordinatorEpoch: first.CoordinatorEpoch}
			if active {
				ack, err := s.cdnReceipt(f.ctx, c, receipt)
				must(t, err)
				if ack.GetReceiptAck().Disposition != pb.Disposition_STORED {
					t.Fatal("missing initial receipt")
				}
			}
			// Restore a legacy manifest before a node reconnects to an updated API.
			legacy := proto.Clone(plan).(*artifact.CDNPlan)
			legacy.Sites = []*artifact.Site{{Origins: []*artifact.CDNOrigin{{Address: []byte{10, 0, 0, 1}, Port: 443, Host: "origin.example"}}}}
			raw, err := proto.Marshal(&artifact.Manifest{Payload: &artifact.Manifest_Cdn{Cdn: legacy}})
			must(t, err)
			f.exec("UPDATE cdn_releases SET cdn_manifest=?,renew_seconds=300,renew_at=UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE", raw)
			req := &pb.ArtifactRequest{ArtifactId: first.ArtifactId, Session: c.wire, Target: first.Desired.Target}
			if _, err := s.CDNArtifact(f.ctx, f.machine, f.cert, req); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("unsafe download: %v", err)
			}
			c, err = s.acquire(f.ctx, f.machine, f.cert)
			must(t, err)
			c.cdn = true
			f.queue()
			frame, err := s.nextTask(f.ctx, c)
			must(t, err)
			if frame.GetLinkProbe() == nil || c.cdnPending != nil {
				t.Fatal("blocked CDN snapshot interfered with probe dispatch")
			}
			f.count(1, "SELECT COUNT(*) FROM cdn_releases WHERE error_code='cdn_origin_blocked'")
			if active {
				f.count(1, "SELECT COUNT(*) FROM assignments WHERE state='degraded' AND active_rev=1")
				f.count(1, "SELECT COUNT(*) FROM cdn_releases WHERE verified=1 AND renew_at<=UTC_TIMESTAMP(6) AND receipt_id=?", receipt.ReceiptId)
			} else {
				f.count(1, "SELECT COUNT(*) FROM assignments WHERE state='failed' AND active_rev=0")
				f.count(1, "SELECT COUNT(*) FROM cdn_releases WHERE verified IS NULL AND renew_at IS NULL")
				ack, err := s.cdnReceipt(f.ctx, c, receipt)
				must(t, err)
				if ack.GetReceiptAck().Disposition != pb.Disposition_SUPERSEDED {
					t.Fatal("late receipt reactivated a prohibited snapshot")
				}
			}
			work, err := s.pendingTasks(f.ctx, c)
			must(t, err)
			if work.cdn {
				t.Fatal("quarantined revision still eligible for dispatch")
			}
			_, err = PublishCDNRelease(f.ctx, f.db, f.machine, 1, plan, time.Now().Add(time.Hour))
			must(t, err)
			frame, err = s.nextTask(f.ctx, c)
			must(t, err)
			if frame.GetInstruction().GetDesired().GetRevision() != 2 {
				t.Fatal("safe successor not sent on the existing session")
			}
		})
	}
}
