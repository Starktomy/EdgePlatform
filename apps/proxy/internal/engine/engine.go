// Package engine defines the process-local adapter boundary. It owns no remote sessions.
package engine

import (
	"context"
	"errors"
	"time"

	"edge.local/platform/contracts/policy"
)

type Profile = policy.Profile

// Build describes a specific tested worker, never a feature claimed by the upstream name.
type Build struct {
	ID       string
	Handler  policy.Handler
	Profiles []Profile
}

var ErrUnsupported = errors.New("no verified build for this profile")

// Select matches only the requested, verified implementation. Fail closed on
// unsupported transport, security, accounting or revocation requirements.
func Select(want Profile, builds []Build) (Build, error) {
	handler, ok := policy.HandlerFor(want)
	if !ok {
		return Build{}, ErrUnsupported
	}
	for _, b := range builds {
		if b.ID == "" || b.Handler != handler {
			continue
		}
		for _, p := range b.Profiles {
			if p.Protocol != want.Protocol || p.Transport != want.Transport || p.Security != want.Security || p.Flow != want.Flow {
				continue
			}
			if want.UDP && !p.UDP || want.RequireDisconnect && !p.RequireDisconnect || want.RequireAccounting && !p.RequireAccounting {
				continue
			}
			return b, nil
		}
	}
	return Build{}, ErrUnsupported
}

// The local handle refers to an authenticated, worker-scoped immutable artifact.
type Version struct {
	AssignmentID string
	Revision     uint64
	Digest       [32]byte
}
type Candidate struct {
	Version
	BaseRevision uint64
	Profile      Profile
	Handle       string
}
type AccessUpdate struct {
	AssignmentID, OperationID, Handle string
	BaseRevision, Revision            uint64
	FullSnapshot                      bool
}
type Revocation struct {
	AssignmentID, OperationID, CredentialID string
	ThroughGeneration                       uint64
	CloseExisting                           bool
	Deadline                                time.Time
}
type Evidence struct {
	Active               Version
	AccessRevision       uint64
	NewAdmissionsBlocked bool
	Closed, Remaining    uint64
	FailureCodes         map[string]string
}
type Counter struct {
	PrincipalID, CredentialID, EndpointID, GrantID, Epoch string
	Generation, Up, Down                                  uint64
}
type Adapter interface {
	Capabilities() Build
	Prepare(context.Context, Candidate) error
	Activate(context.Context, Version) (Evidence, error)
	Verify(context.Context, Version) (Evidence, error)
	Rollback(context.Context, Version) (Evidence, error)
	UpdateAccess(context.Context, AccessUpdate) (Evidence, error)
	Revoke(context.Context, Revocation) (Evidence, error)
	Snapshot(context.Context, string) ([]Counter, error)
	Drain(context.Context, string, time.Time) (Evidence, error)
	Stop(context.Context) error
}
