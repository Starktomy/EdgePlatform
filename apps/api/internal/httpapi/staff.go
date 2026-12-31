package httpapi

import "edge.local/platform/apps/api/internal/authorization"

// Only attach these guards to authenticated routes on the staff listener.
func staffOnly(role authorization.StaffRole) func(operation) operation {
	return func(fn operation) operation {
		return func(r *request) (any, error) {
			if !role.Allows(r.principal.Roles) {
				return nil, forbidden
			}
			return fn(r)
		}
	}
}

var (
	machineOnly    = staffOnly(authorization.Machine)
	catalogStaff   = staffOnly(authorization.Catalog)
	financeStaff   = staffOnly(authorization.Finance)
	customerStaff  = staffOnly(authorization.Customers)
	supportStaff   = staffOnly(authorization.Support)
	proxyStaff     = staffOnly(authorization.Proxy)
	cdnStaff       = staffOnly(authorization.CDN)
	networkStaff   = staffOnly(authorization.Network)
	superadminOnly = staffOnly(authorization.Superadmin)
)
