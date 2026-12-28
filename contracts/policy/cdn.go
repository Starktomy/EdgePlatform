package policy

import (
	"bytes"
	"crypto/sha256"

	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

const CDNCapability = "cdn_https_v1"

func CDNTarget(t *pb.Target) bool {
	return t.GetModule() == pb.Module_CDN && len(t.AssignmentId) == 16 && len(t.ResourceId) == 16 && len(t.ProtoReflect().GetUnknown()) == 0
}

// CDN uses listener probe evidence. An access-bundle receipt or routing key
// can never stand in for a successful CDN probe.
func ValidCDNReceipt(r *pb.Result, i *pb.Instruction) bool {
	if !CDNTarget(i.GetDesired().GetTarget()) || !proto.Equal(r.GetRequested(), i.Desired) ||
		len(r.GetReceiptId()) != 16 || !bytes.Equal(r.OperationId, i.OperationId) || r.CoordinatorEpoch != i.CoordinatorEpoch ||
		r.ExecutedUnderEpoch == 0 || r.Access != nil || len(r.BackboneKeys) > 0 || len(r.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	if len(r.Prefetches) > 16 {
		return false
	}
	seen := make(map[string]bool, len(r.Prefetches))
	for _, result := range r.Prefetches {
		if result == nil || len(result.JobId) != 16 || result.Completed == (result.ErrorCode != "") ||
			len(result.ErrorCode) > 64 || seen[string(result.JobId)] {
			return false
		}
		seen[string(result.JobId)] = true
	}
	switch r.State {
	case pb.ResultState_VERIFIED:
		return proto.Equal(r.Active, i.Desired) && len(r.EvidenceSha256) == sha256.Size && bytes.Equal(r.EvidenceSha256, i.Desired.ContentSha256) && r.ErrorCode == ""
	case pb.ResultState_FAILED:
		return len(r.Prefetches) == 0 && len(r.ErrorCode) > 0 && len(r.ErrorCode) <= 64 && len(r.EvidenceSha256) == 0 &&
			(r.Active == nil || proto.Equal(r.Active.Target, i.Desired.Target) && r.Active.Revision <= i.Desired.Revision && len(r.Active.ContentSha256) == sha256.Size)
	}
	return false
}
