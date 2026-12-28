// Package device contains wire-level invariants shared by EdgeNode and EdgeAPI.
package device

import "crypto/sha256"

// EnrollmentProof returns the bytes to sign with the private key matching the CSR.
// Both peers enforce a 16-byte enrollment ID and 32-byte token.
func EnrollmentProof(token, enrollmentID, csrDER []byte) []byte {
	tokenHash, csrHash := sha256.Sum256(token), sha256.Sum256(csrDER)
	msg := append([]byte("edge.control.v1/Enroll\x00"), tokenHash[:]...)
	msg = append(msg, enrollmentID...)
	return append(msg, csrHash[:]...)
}
