package machinestream

import (
	pb "edge.local/platform/contracts/gen/control/v1"
	"testing"
)

func TestPendingDeadlineIsModuleLocal(t *testing.T) {
	c := session{proxyPending: &pb.Instruction{ExecuteBeforeUnix: 5}, routingPending: &pb.Instruction{ExecuteBeforeUnix: 7}, cdnPending: &pb.Instruction{ExecuteBeforeUnix: 8}, proxyRevision: 3, routingRevision: 5, cdnRevision: 4}
	c.expirePending(5)
	if c.proxyPending != nil || c.cdnPending == nil || c.routingPending == nil || c.proxyRevision != 3 {
		t.Fatal("proxy expiry affected other work or its watermark")
	}
	c.expirePending(7)
	if c.cdnPending == nil || c.routingPending != nil || c.routingRevision != 5 {
		t.Fatal("routing expiry affected CDN or its watermark")
	}
	c.expirePending(8)
	if c.cdnPending != nil || c.cdnRevision != 4 {
		t.Fatal("CDN expiry lost watermark")
	}
}
