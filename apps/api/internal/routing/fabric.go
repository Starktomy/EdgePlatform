package routing

import (
	"cmp"
	"context"
	"slices"
)

type FabricRequest struct {
	ASN         uint32             `json:"asn"`
	Routers     []string           `json:"routers"`
	Transport   string             `json:"transport"`
	Links       []FabricLink       `json:"links,omitempty"`
	IBGP        string             `json:"ibgp"`
	Reflectors  []string           `json:"reflectors,omitempty"`
	Attachments []FabricAttachment `json:"attachments,omitempty"`
}

type FabricLink struct {
	Left  string `json:"left"`
	Right string `json:"right"`
	Cost  uint32 `json:"cost"`
}

type FabricAttachment struct {
	MachineID string   `json:"machine_id"`
	Gateways  []string `json:"gateways"` // Ordered, primary first.
}

type FabricSession struct {
	Left         string `json:"left"`
	Right        string `json:"right"`
	Reflector    string `json:"reflector,omitempty"` // Only this end treats the other as an RR client.
	LeftNextHop  string `json:"left_next_hop"`
	RightNextHop string `json:"right_next_hop"`
	Cost         uint32 `json:"cost"`
}

type FabricPreview struct {
	ASN         uint32             `json:"asn"`
	Links       []FabricLink       `json:"links"`
	Sessions    []FabricSession    `json:"sessions"`
	Attachments []FabricAttachment `json:"attachments"`
	Bridges     []FabricLink       `json:"bridges"`
	CutRouters  []string           `json:"cut_routers"`
	Warnings    []FabricWarning    `json:"warnings"`
}

type FabricWarning struct {
	Code      string `json:"code"`
	MachineID string `json:"machine_id,omitempty"`
}

// PreviewFabric has no release, draft or key side effects. The planning ASN
// and the candidate router roles are not evidence of authorization to publish.
func (s *Service) PreviewFabric(ctx context.Context, actor string, input FabricRequest) (FabricPreview, error) {
	inventory, err := s.ListRouterMachines(ctx, actor)
	if err != nil {
		return FabricPreview{}, err
	}
	return planFabric(input, inventory)
}

func planFabric(input FabricRequest, inventory []RouterMachine) (FabricPreview, error) {
	routers := slices.Sorted(slices.Values(input.Routers))
	n := len(routers)
	if n < 1 || n > 64 || input.ASN == 0 || input.ASN == 23456 || input.ASN == 65535 || input.ASN == ^uint32(0) ||
		len(input.Links) > 512 || len(input.Attachments) > 256 ||
		(input.Transport != "full" && input.Transport != "partial") || (input.Transport == "full" && len(input.Links) > 0) ||
		(input.IBGP != "full" && input.IBGP != "rr") || (input.IBGP == "full" && len(input.Reflectors) != 0) ||
		(input.IBGP == "rr" && (len(input.Reflectors) == 0 || len(input.Reflectors) >= n)) {
		return FabricPreview{}, ErrInvalid
	}
	out := FabricPreview{ASN: input.ASN, Links: []FabricLink{}, Sessions: []FabricSession{}, Attachments: []FabricAttachment{}, Bridges: []FabricLink{}, CutRouters: []string{}, Warnings: []FabricWarning{}}
	warn := func(code, id string) { out.Warnings = append(out.Warnings, FabricWarning{code, id}) }
	machines := map[string]RouterMachine{}
	for _, m := range inventory {
		if m.Lifecycle != "draining" && m.Lifecycle != "revoked" && m.Lifecycle != "retired" {
			machines[m.ID] = m
		}
	}
	index := map[string]int{}
	for i, id := range routers {
		m, ok := machines[id]
		if !ok || !validID(id) || i > 0 && routers[i-1] == id {
			return FabricPreview{}, ErrInvalid
		}
		index[id] = i
		if !m.Routing {
			warn("routing_not_assigned", id)
		}
		if m.Lifecycle != "online" {
			warn("machine_not_online", id)
		}
	}
	// A positive cost permits independent, loop-free first-hop selection in
	// each direction. The limits above keep every valid sum below infinity.
	const infinity = uint32(1 << 30)
	dist := make([][]uint32, n)
	adjacent := make([][]uint32, n)
	for i := range n {
		dist[i] = make([]uint32, n)
		adjacent[i] = make([]uint32, n)
		for j := range n {
			if i != j {
				dist[i][j] = infinity
			}
		}
	}
	link := func(i, j int, cost uint32) {
		dist[i][j], dist[j][i] = cost, cost
		adjacent[i][j], adjacent[j][i] = cost, cost
	}
	if input.Transport == "full" {
		for i := range n {
			for j := 0; j < i; j++ {
				link(i, j, 100)
			}
		}
	} else {
		for _, edge := range input.Links {
			i, ok := index[edge.Left]
			j, found := index[edge.Right]
			if !ok || !found || i == j || edge.Cost < 1 || edge.Cost > 1000000 || adjacent[i][j] != 0 {
				return FabricPreview{}, ErrInvalid
			}
			link(i, j, edge.Cost)
		}
	}
	for k := range n {
		for i := range n {
			for j := range n {
				dist[i][j] = min(dist[i][j], dist[i][k]+dist[k][j])
			}
		}
	}
	if slices.Contains(dist[0], infinity) {
		return FabricPreview{}, ErrDisconnected
	}
	bridges, cuts := failurePoints(adjacent)
	for i, id := range routers {
		if cuts[i] {
			out.CutRouters = append(out.CutRouters, id)
		}
		for j := i + 1; j < n; j++ {
			if cost := adjacent[i][j]; cost != 0 {
				edge := FabricLink{id, routers[j], cost}
				out.Links = append(out.Links, edge)
				if bridges[[2]int{i, j}] {
					out.Bridges = append(out.Bridges, edge)
				}
			}
		}
	}

	// Reflectors peer with one another as regular iBGP neighbors. No leaf
	// participates in either the transport graph or route reflection.
	validateGroup := func(ids []string) (map[string]bool, bool) {
		members, domains := map[string]bool{}, map[string]bool{}
		for _, id := range ids {
			if _, ok := index[id]; !ok || members[id] {
				return nil, false
			}
			members[id] = true
			if fd := machines[id].FaultDomain; fd != "" {
				domains[fd] = true
			}
		}
		return members, len(domains) >= 2
	}
	rrs, diverse := validateGroup(input.Reflectors)
	if rrs == nil {
		return FabricPreview{}, ErrInvalid
	}
	if len(rrs) == 1 {
		warn("single_rr", input.Reflectors[0])
	} else if len(rrs) > 1 && !diverse {
		warn("rr_failure_domain", "")
	}
	first := func(i, j int) string {
		if adjacent[i][j] == dist[i][j] {
			return routers[j]
		}
		for k, cost := range adjacent[i] {
			if cost != 0 && dist[i][j] == cost+dist[k][j] {
				return routers[k]
			}
		}
		return ""
	}
	for i, a := range routers {
		for j := i + 1; j < n; j++ {
			b := routers[j]
			if input.IBGP == "rr" && !rrs[a] && !rrs[b] {
				continue
			}
			session := FabricSession{Left: a, Right: b, Cost: dist[i][j], LeftNextHop: first(i, j), RightNextHop: first(j, i)}
			if rrs[a] != rrs[b] {
				if rrs[a] {
					session.Reflector = a
				} else {
					session.Reflector = b
				}
			}
			out.Sessions = append(out.Sessions, session)
		}
	}
	leaves := slices.Clone(input.Attachments)
	slices.SortFunc(leaves, func(a, b FabricAttachment) int { return cmp.Compare(a.MachineID, b.MachineID) })
	for i, leaf := range leaves {
		id := leaf.MachineID
		_, core := index[id]
		m, ok := machines[id]
		if !ok || !validID(id) || core || m.Routing || i > 0 && leaves[i-1].MachineID == id || len(leaf.Gateways) == 0 || len(leaf.Gateways) > 8 {
			return FabricPreview{}, ErrInvalid
		}
		group, diverse := validateGroup(leaf.Gateways)
		if group == nil {
			return FabricPreview{}, ErrInvalid
		}
		if len(group) == 1 {
			warn("single_gateway", id)
		} else if !diverse {
			warn("gateway_failure_domain", id)
		}
		if m.Lifecycle != "online" {
			warn("machine_not_online", id)
		}
		out.Attachments = append(out.Attachments, leaf)
	}
	return out, nil
}

// failurePoints finds physical single points of failure even when every
// logical BGP session would be reachable before a failure.
func failurePoints(edges [][]uint32) (map[[2]int]bool, []bool) {
	n := len(edges)
	seen, low := make([]int, n), make([]int, n)
	cuts := make([]bool, n)
	bridges := map[[2]int]bool{}
	clock := 0
	var visit func(int, int)
	visit = func(i, parent int) {
		clock++
		seen[i], low[i] = clock, clock
		children := 0
		for j, cost := range edges[i] {
			if cost == 0 || j == parent {
				continue
			}
			if seen[j] != 0 {
				low[i] = min(low[i], seen[j])
				continue
			}
			visit(j, i)
			children++
			low[i] = min(low[i], low[j])
			if low[j] > seen[i] {
				bridges[[2]int{min(i, j), max(i, j)}] = true
			}
			if parent != -1 && low[j] >= seen[i] {
				cuts[i] = true
			}
		}
		if parent == -1 {
			cuts[i] = children > 1
		}
	}
	visit(0, -1)
	return bridges, cuts
}
