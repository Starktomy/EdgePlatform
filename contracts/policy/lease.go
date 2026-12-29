package policy

import (
	"crypto/sha256"
	"encoding/binary"
)

// LeaseBinding identifies the same authorization across equivalent releases.
// A change of endpoint, assignment, credential, policy or quota requires a
// fresh admission. No login material is sent to the lease broker.
func LeaseBinding(assignment, principal, endpoint, grant, policy [16]byte, generation uint64) [32]byte {
	b := []byte("edge.proxy.lease.v1\x00")
	for _, id := range [][16]byte{assignment, principal, endpoint, grant, policy} {
		b = append(b, id[:]...)
	}
	return sha256.Sum256(binary.BigEndian.AppendUint64(b, generation))
}
