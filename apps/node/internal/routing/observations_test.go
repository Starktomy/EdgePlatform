package routing

import (
	"context"
	"testing"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

func TestBIRDProtocolSummary(t *testing.T) {
	s := BIRDSpeaker{Run: func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`BIRD 2.18 ready.
edge_kernel4 Kernel master4 up
  Routes: 0 imported, 29 exported, 0 preferred
edge_peer_c0000202 BGP --- up
  BGP state: Established
  Routes:         1034764 imported, 2 exported, 3 preferred
edge_origin4 Static master4 up
  Routes: 1 imported, 0 exported, 1 preferred
edge_peer_c0000203 BGP --- start
  BGP state: Active
edge_kernel6 Kernel master6 up
  Routes: 0 imported, 3 exported, 0 preferred
`), nil
	}}
	peers := []*artifact.Peer{{Id: randomBytes(16), RemoteIp: []byte{192, 0, 2, 2}}, {Id: randomBytes(16), RemoteIp: []byte{192, 0, 2, 3}}}
	got, err := s.observe(t.Context(), peers)
	if err != nil || len(got) != 2 || got[0].State != "established" || got[0].AcceptedCount != 1034764 || got[0].ExportedCount != 2 || got[1].State != "active" || got[1].KernelExportedCount != 32 {
		t.Fatalf("summary: %+v, %v", got, err)
	}
	peers[1].RemoteIp[3] = 4
	if _, err = s.observe(t.Context(), peers); err == nil {
		t.Fatal("missing BGP protocol accepted")
	}
}
