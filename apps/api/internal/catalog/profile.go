// Package catalog validates a public profile before it can be saved or sold.
package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"edge.local/platform/contracts/policy"
)

// ProfileInput only contains the selected protocol fields, not the entire API request.
type ProfileInput struct {
	Protocol      string `json:"protocol"`
	LinkTransport string `json:"link_transport"`
	SecurityMode  string `json:"security_mode"`
	FlowKey       string `json:"flow_key,omitempty"`
}

// ParseProfile accepts one closed object with no implementation overrides.
func ParseProfile(data []byte) (policy.Profile, error) {
	var raw ProfileInput
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return policy.Profile{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return policy.Profile{}, errors.New("expected exactly one profile")
	}
	p := policy.Profile{Protocol: raw.Protocol, Transport: raw.LinkTransport, Security: raw.SecurityMode, Flow: raw.FlowKey}
	if _, ok := policy.HandlerFor(p); !ok {
		return policy.Profile{}, errors.New("unsupported proxy profile")
	}
	return p, nil
}
