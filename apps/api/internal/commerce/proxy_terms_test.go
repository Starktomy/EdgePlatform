package commerce

import (
	"bytes"
	"strconv"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/provision"
	"edge.local/platform/apps/api/internal/subscription"
)

func TestProxyTermsFollowPaidRenewalAndRefund(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		t.Run(map[bool]string{true: "explicit", false: "contract"}[fixed], func(t *testing.T) {
			f := newFulfillmentFixture(t)
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			f.items = f.items[:1]
			f.items[0].Quantity = 1
			f.exec(`INSERT INTO plan_items(plan_version,line_no,kind,policy)
 SELECT plan_version,3,'forward','{}' FROM prices WHERE id=UNHEX(?)`, f.items[0].PriceID)
			f.exec("INSERT INTO forward_control(id,http_port,socks_port) VALUES(1,18880,18881)")
			f.paid()
			f.process(true)
			f.exec("UPDATE contracts SET valid_until='2096-01-31 01:23:45.678901'")
			f.exec("UPDATE payment_channels SET account_key='local',signing_ref='sandbox:local'")
			var contract, entitlement, forward string
			check(f.db.QueryRowContext(f.ctx, `SELECT LOWER(HEX(s.contract_id)),LOWER(HEX(s.id)),LOWER(HEX(f.id))
 FROM entitlements s JOIN entitlements f ON f.contract_id=s.contract_id WHERE s.kind='subscription' AND f.kind='forward'`).
				Scan(&contract, &entitlement, &forward))
			var until *time.Time
			if fixed {
				end := time.Date(2096, 1, 15, 0, 0, 0, 0, time.UTC)
				until = &end
			}
			client, err := subscription.New(f.db, bytes.Repeat([]byte{2}, 32))
			check(err)
			first, err := client.CreateSubscription(f.ctx, f.actor, f.project, newID(), subscription.CreateInput{
				EntitlementID: entitlement, Name: "customer", Format: "sing-box", ExpiresAt: until,
			})
			check(err)
			_, err = client.RotateSubscription(f.ctx, f.actor, f.project, newID(), first.ID, true)
			check(err)
			account, err := f.CreateForwardLogin(f.ctx, f.actor, f.project, newID(), forward, "term_test")
			check(err)
			_, err = f.RotateForwardLogin(f.ctx, f.actor, f.project, newID(), account.ID)
			check(err)
			staff, machine := newID(), newID()
			f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", staff, staff+"@example.test")
			for _, role := range []string{"proxy", "finance"} {
				f.exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff',?,UNHEX(REPEAT('00',16)))`, newID(), staff, role)
			}
			f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'proxy','local','enrolled',1,'["singbox_v1"]')`, machine, provision.PlatformScopeID)
			operator, err := provision.New(f.db, bytes.Repeat([]byte{2}, 32))
			check(err)
			svc, err := operator.CreateService(f.ctx, staff, newID(), provision.CreateServiceInput{
				Name: "term", Protocol: "vless", MinReady: 1, TemplateID: newID(), LinkTransport: "tcp", SecurityMode: "none",
			})
			check(err)
			ep, err := operator.CreateEndpoint(f.ctx, staff, newID(), provision.CreateEndpointInput{
				ServiceID: svc.ID, MachineID: machine, ListenPort: 18500, Host: "127.0.0.1", Port: 18500,
			})
			check(err)
			group, err := operator.CreateGroup(f.ctx, staff, newID(), provision.CreateGroupInput{Name: "local", Region: "test", EndpointIDs: []string{ep.ID}})
			check(err)
			grant := provision.GrantRightInput{GroupID: group.ID, ValidUntil: until}
			right, err := operator.GrantRight(f.ctx, staff, entitlement, "grant", grant)
			check(err)
			if right.FollowsContract == fixed {
				t.Fatal("wrong group expiry mode")
			}
			f.exec(`INSERT INTO singbox_controls(machine_id,revision,active_revision,ttl_seconds,created_at,updated_at)
 VALUES(UNHEX(?),1,1,120,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, machine)
			f.exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),4,UNHEX(?),1,1,'active')`, machine, provision.PlatformScopeID, machine, machine)
			verify := func(date string, revision int) {
				t.Helper()
				f.count(1, "SELECT COUNT(*) FROM credential_versions WHERE principal_id=UNHEX(?) AND generation=2 AND revoked_at IS NULL AND valid_until=?", account.ID, date)
				f.count(1, "SELECT COUNT(*) FROM forward_control WHERE revision=?", revision+2)
				f.count(1, "SELECT COUNT(*) FROM assignments WHERE desired_rev=? AND active_rev=1 AND state='degraded'", revision)
				f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE revision=?", revision)
				subEnd := date
				if fixed {
					subEnd = "2096-01-15 00:00:00"
				}
				f.count(1, "SELECT COUNT(*) FROM credential_versions WHERE principal_id=UNHEX(?) AND generation=2 AND revoked_at IS NULL AND valid_until=?", first.ID, subEnd)
				f.count(1, "SELECT COUNT(*) FROM subscription_tokens WHERE revoked_at IS NULL AND expires_at=?", subEnd)
				f.count(1, "SELECT COUNT(*) FROM proxy_group_rights WHERE valid_until=?", subEnd)
				f.count(2, "SELECT COUNT(*) FROM credential_versions WHERE generation=1 AND revoked_at IS NOT NULL AND valid_until<'2096-02-01'")
				f.count(1, "SELECT COUNT(*) FROM subscription_tokens WHERE revoked_at IS NOT NULL AND expires_at<'2096-02-01'")
			}
			quote, err := f.RenewContractQuote(f.ctx, f.actor, f.org, contract, newID(), f.items[0].PriceID)
			check(err)
			order, err := f.Place(f.ctx, f.actor, f.org, newID(), quote.ID)
			check(err)
			_, err = f.CheckoutSandbox(f.ctx, f.actor, f.org, order, f.merchant, newID())
			check(err)
			f.process(true)
			verify("2096-02-29 01:23:45.678901", 2)
			replay, err := operator.GrantRight(f.ctx, staff, entitlement, "grant", grant)
			check(err)
			if replay.ID != right.ID {
				t.Fatal("renewal replaced grant")
			}
			amount, err := strconv.ParseInt(quote.AmountMinor, 10, 64)
			check(err)
			refund, err := f.RequestRefund(f.ctx, f.actor, f.org, order, newID(), amount, "refund renewal")
			check(err)
			_, err = f.ReviewRefund(f.ctx, staff, newID(), refund.ID, "approve", "verified")
			check(err)
			for range 2 {
				_, err = f.SubmitRefund(f.ctx, staff, refund.ID, newID())
				check(err)
			}
			verify("2096-01-31 01:23:45.678901", 3)
		})
	}
}
