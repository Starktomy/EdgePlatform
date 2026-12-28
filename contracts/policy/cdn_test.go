package policy

import (
	"crypto/sha256"
	"testing"

	pb "edge.local/platform/contracts/gen/control/v1"
)

func TestCDNReceiptCarriesBoundedPrefetchResults(t *testing.T) {
	target := &pb.Target{Module: pb.Module_CDN, AssignmentId: make([]byte, 16), ResourceId: make([]byte, 16)}
	digest := sha256.Sum256(nil)
	version := &pb.Version{Target: target, Revision: 1, ContentSha256: digest[:]}
	instruction := &pb.Instruction{OperationId: make([]byte, 16), Desired: version, CoordinatorEpoch: 1}
	result := &pb.Result{ReceiptId: make([]byte, 16), OperationId: instruction.OperationId, Requested: version,
		Active: version, State: pb.ResultState_VERIFIED, EvidenceSha256: digest[:], ExecutedUnderEpoch: 1,
		CoordinatorEpoch: 1, Prefetches: []*pb.PrefetchResult{{JobId: make([]byte, 16), Completed: true}}}
	if !ValidCDNReceipt(result, instruction) {
		t.Fatal("valid prefetch result rejected")
	}
	result.Prefetches[0].Completed = false
	if ValidCDNReceipt(result, instruction) {
		t.Fatal("failed prefetch without error code accepted")
	}
	result.Prefetches[0].ErrorCode = "prefetch_failed"
	if !ValidCDNReceipt(result, instruction) {
		t.Fatal("failed cache job rejected")
	}
	result.Prefetches = append(result.Prefetches, result.Prefetches[0])
	if ValidCDNReceipt(result, instruction) {
		t.Fatal("duplicate cache job accepted")
	}
}
