package lifecycle

import "testing"

func TestStateGraphs(t *testing.T) {
	for table, edges := range graph {
		seen := map[string]bool{"": true}
		queue := []string{""}
		if len(edges[""]) == 0 {
			t.Errorf("%s no initial state", table)
		}
		for len(queue) > 0 {
			src := queue[0]
			queue = queue[1:]
			for _, dst := range edges[src] {
				if dst == "" || dst == src {
					t.Errorf("bad edge %s %s %s", table, src, dst)
				}
				if !seen[dst] {
					seen[dst] = true
					queue = append(queue, dst)
				}
			}
		}
		for src := range edges {
			if !seen[src] {
				t.Errorf("%s unreachable %s", table, src)
			}
		}
	}
}
func TestGuard(t *testing.T) {
	if !Allowed("orders", "pending", "paid") {
		t.Fatal("verified payment edge missing")
	}
	for _, c := range [][3]string{{"jobs", "committing", "rolling_back"}, {"orders", "expired", "paid"}, {"assistant_proposals", "draft", "released"}, {"quota_grants", "settled", "issued"}, {"unknown", "", "active"}} {
		if Allowed(c[0], c[1], c[2]) {
			t.Error(c)
		}
	}
}
