package machinestream

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/platformsettings"
	pb "edge.local/platform/contracts/gen/control/v1"
	sec "edge.local/platform/contracts/security"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSecurityReplayAndOwnership(t *testing.T) {
	f := newFixture(t)
	secret := random(32)
	service := NewWithSecret(f.db, random(16), nil, time.Second, 20*time.Second, secret)
	lease, err := service.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	report := sec.Report{Version: 1, Firewall: "ready", CDN: "off", Proxy: "off", Journal: "ready", XDP: "observe", Events: []sec.Event{
		{ID: hex.EncodeToString(random(16)), Kind: "port_probe", Source: "192.0.2.5", Count: 12, Action: "record", Time: time.Now().Unix()},
	}}
	send := func() error {
		raw, _ := json.Marshal(report)
		reply, err := service.SyncSecurity(f.ctx, f.machine, f.cert, &pb.SecurityReport{Session: lease.wire, ReportJson: raw})
		if err != nil {
			return err
		}
		_, err = (sec.Envelope{Data: reply.PlanJson, Signature: reply.Signature}).Verify(reply.PublicKey, hex.EncodeToString(f.machine), 1, time.Now())
		return err
	}
	must(t, send())
	must(t, send())
	next := random(32)
	tx, err := f.db.BeginTx(f.ctx, nil)
	must(t, err)
	must(t, platformsettings.RotateSettings(f.ctx, tx, secret, next))
	must(t, tx.Commit())
	service = NewWithSecret(f.db, random(16), nil, time.Second, 20*time.Second, next)
	lease, err = service.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	must(t, send())
	var n int
	var source string
	must(t, f.db.QueryRow("SELECT COUNT(*),MIN(source_network) FROM security_events").Scan(&n, &source))
	if n != 1 || source != "192.0.2.0/24" {
		t.Fatal("replayed event or exposed source")
	}
	report.Events[0].Count++
	conflict := status.Convert(send())
	if conflict.Code() != codes.AlreadyExists || len(conflict.Details()) != 1 || conflict.Details()[0].(*errdetails.PreconditionFailure).Violations[0].Subject != report.Events[0].ID {
		t.Fatal("changed replay was accepted")
	}
	report.Events = nil
	_, err = NewWithSecret(f.db, random(16), nil, time.Second, 20*time.Second, secret).acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	if send() == nil {
		t.Fatal("superseded owner received a snapshot")
	}
}
