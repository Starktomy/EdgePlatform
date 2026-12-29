package routing

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
)

func fabricSample() (FabricRequest, []RouterMachine) {
	inv := []RouterMachine{}
	for i := range 5 {
		inv = append(inv, RouterMachine{ID: fmt.Sprintf("%032x", i+1), Lifecycle: "online", FaultDomain: fmt.Sprint(i % 2), Routing: i < 4})
	}
	a, b, c, d := inv[0].ID, inv[1].ID, inv[2].ID, inv[3].ID
	return FabricRequest{ASN: 64512, Transport: "partial", Routers: []string{b, d, c, a}, Links: []FabricLink{{a, b, 30}, {b, c, 20}, {c, d, 10}}, IBGP: "rr", Reflectors: []string{b, c}, Attachments: []FabricAttachment{{inv[4].ID, []string{d, a}}}}, inv
}

func TestFabricPlaneSeparation(t *testing.T) {
	in, inv := fabricSample()
	a, b, c, d := inv[0].ID, inv[1].ID, inv[2].ID, inv[3].ID
	p, err := planFabric(in, inv)
	if err != nil || len(p.Warnings) > 0 || len(p.Sessions) != 5 || len(p.Bridges) != 3 || !slices.Equal(p.CutRouters, []string{b, c}) || p.Attachments[0].Gateways[0] != d {
		t.Fatalf("plan: %+v %v", p, err)
	}
	if p.Sessions[1] != (FabricSession{a, c, c, b, b, 50}) || p.Sessions[2].Reflector != "" {
		t.Fatalf("RR relationships: %+v", p.Sessions)
	}
	slices.Reverse(in.Routers)
	slices.Reverse(in.Links)
	slices.Reverse(in.Reflectors)
	p2, err := planFabric(in, inv)
	if err != nil || !reflect.DeepEqual(p, p2) {
		t.Fatal("input order changed the plan")
	}
	in.IBGP = "full"
	in.Reflectors = nil
	in.Links = append(in.Links, FabricLink{a, d, 100})
	p, err = planFabric(in, inv)
	if err != nil || len(p.Sessions) != 6 || len(p.Links) != 4 || len(p.Bridges)+len(p.CutRouters) != 0 || p.Sessions[2] != (FabricSession{a, d, "", b, c, 60}) {
		t.Fatalf("ring: %+v %v", p, err)
	}
	in.Transport = "full"
	in.Links = nil
	p, err = planFabric(in, inv)
	if err != nil || len(p.Sessions) != 6 || len(p.Links) != 6 || len(p.Bridges) != 0 {
		t.Fatalf("mesh: %+v %v", p, err)
	}
}

func TestFabricSingleGatewayAndSharedFailureDomain(t *testing.T) {
	in, inv := fabricSample()
	inv[1].FaultDomain = inv[2].FaultDomain
	in.Attachments[0].Gateways = in.Attachments[0].Gateways[:1]
	p, err := planFabric(in, inv)
	if err != nil || !slices.Equal(p.Warnings, []FabricWarning{{"rr_failure_domain", ""}, {"single_gateway", inv[4].ID}}) {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestFabricRejectsInvalidCandidates(t *testing.T) {
	in, inv := fabricSample()
	in.Links = in.Links[:2]
	if _, err := planFabric(in, inv); !errors.Is(err, ErrDisconnected) {
		t.Fatal(err)
	}
	for i, bad := range []func(*FabricRequest, []RouterMachine){
		func(p *FabricRequest, m []RouterMachine) { p.ASN = 0 },
		func(p *FabricRequest, m []RouterMachine) { p.Transport = "full" },
		func(p *FabricRequest, m []RouterMachine) { p.IBGP = "full" },
		func(p *FabricRequest, m []RouterMachine) { p.Reflectors = nil },
		func(p *FabricRequest, m []RouterMachine) { p.Reflectors = []string{m[4].ID} },
		func(p *FabricRequest, m []RouterMachine) { p.Reflectors = p.Routers },
		func(p *FabricRequest, m []RouterMachine) { p.Links[0].Cost = 0 },
		func(p *FabricRequest, m []RouterMachine) { p.Links = append(p.Links, FabricLink{m[1].ID, m[0].ID, 1}) },
		func(p *FabricRequest, m []RouterMachine) { p.Links[0].Right = p.Links[0].Left },
		func(p *FabricRequest, m []RouterMachine) { m[4].Lifecycle = "revoked" },
		func(p *FabricRequest, m []RouterMachine) { m[1].Lifecycle = "retired" },
		func(p *FabricRequest, m []RouterMachine) { p.Attachments[0].Gateways = []string{m[4].ID} },
		func(p *FabricRequest, m []RouterMachine) { p.Attachments[0].Gateways = []string{m[0].ID, m[0].ID} },
		func(p *FabricRequest, m []RouterMachine) { p.Attachments[0].MachineID = p.Routers[0] },
		func(p *FabricRequest, m []RouterMachine) { p.Attachments = append(p.Attachments, p.Attachments[0]) },
		func(p *FabricRequest, m []RouterMachine) { p.Routers[0] = "unknown" },
	} {
		in, inv := fabricSample()
		bad(&in, inv)
		if _, err := planFabric(in, inv); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid case %d: %v", i, err)
		}
	}
}
