package httpapi

import (
	"testing"

	"edge.local/platform/apps/api/internal/identity"
)

func TestStaffGuards(t *testing.T) {
	for required, guard := range map[string]func(operation) operation{
		"machine": machineOnly, "proxy": proxyStaff, "cdn": cdnStaff,
		"catalog": catalogStaff, "finance": financeStaff, "customers": customerStaff,
		"support": supportStaff, "network": networkStaff, "superadmin": superadminOnly,
	} {
		op := guard(func(*request) (any, error) { return "allowed", nil })
		for _, grant := range []string{"machine", "proxy", "cdn", "catalog", "finance", "customers", "support", "network", "superadmin", "ops", "owner", ""} {
			want := grant == "superadmin" || grant == required || (grant == "ops" && required == "support")
			result, err := op(&request{principal: identity.Principal{Roles: []string{grant}}})
			if want && (err != nil || result != "allowed") || !want && (err != forbidden || result != nil) {
				t.Errorf("grant %q for %s: result=%v err=%v", grant, required, result, err)
			}
		}
	}
}
