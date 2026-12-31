// Package httpapi hosts isolated same-origin APIs for the portal and staff console.
package httpapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"edge.local/platform/apps/api/internal/cdn"
	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/dbwriter"
	"edge.local/platform/apps/api/internal/fleet"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/metering"
	"edge.local/platform/apps/api/internal/platformsettings"
	"edge.local/platform/apps/api/internal/provision"
	"edge.local/platform/apps/api/internal/proxycontrol"
	"edge.local/platform/apps/api/internal/routing"
	"edge.local/platform/apps/api/internal/strictjson"
	"edge.local/platform/apps/api/internal/subscription"
	"edge.local/platform/apps/api/internal/support"
	"edge.local/platform/apps/api/internal/tenancy"
)

const (
	Customer = "customer"
	Staff    = "staff"
)

type Config struct {
	Audience, Origin string
	Static           fs.FS
	Fleet            *fleet.Service
	ControlEndpoints []string
	Control          ControlSettings
	TrustedProxyIPs  []netip.Addr
	Identity         *identity.Service
	Commerce         *commerce.Service
	CDN              *cdn.Service
	Subscription     *subscription.Service
	Provision        *provision.Service
	Routing          *routing.Service
	Metering         *metering.Service
	Support          *support.Service
	Tenancy          *tenancy.Service
	Key              []byte
	SandboxCheckout  bool
	// TLS is nil for the historical HTTPS-only listener. Set it to false when
	// the private listener is plain HTTP behind a trusted HTTPS reverse proxy.
	TLS           *bool
	Settings      *platformsettings.Service
	NodeInstaller func() string
	PublicCA      func() string
}

type server struct {
	Config
	cookie            string
	authThrottle      limiter
	publicThrottle    limiter
	accountThrottle   limiter
	webhookThrottle   limiter
	subThrottle       limiter
	installerThrottle limiter
	subDeliveryMu     sync.RWMutex
	subDelivery       platformsettings.SubscriptionDelivery
	subDeliveryAt     time.Time
	subRotateSeq      atomic.Uint64
}

type silentNotFoundResponse struct{}

type operation func(*request) (any, error)

type acceptedResponse struct{ body any }

type textResponse struct {
	contentType string
	body        string
}

func accepted(body any) any { return acceptedResponse{body: body} }

type request struct {
	w http.ResponseWriter
	*http.Request
	principal        identity.Principal
	token, requestID string
}
type problem struct {
	status       int
	code, detail string
}

func (p problem) Error() string { return p.code }

var (
	invalid         = problem{400, "invalid_request", "请核对请求内容"}
	forbidden       = problem{403, "forbidden", "无权执行此操作"}
	unauthenticated = problem{401, "unauthenticated", "请重新登录"}
	rateLimited     = problem{429, "rate_limited", "请求过于频繁，请稍后重试"}
)

func New(cfg Config) (http.Handler, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || len(cfg.Key) < 32 || cfg.Identity == nil || cfg.Commerce == nil {
		return nil, errors.New("invalid HTTP API configuration")
	}
	if cfg.Origin == "" {
		if cfg.TLS == nil || *cfg.TLS {
			return nil, errors.New("an omitted web origin requires a private HTTP listener")
		}
	} else if u.Scheme != "https" || u.Hostname() == "" || cfg.Origin != "https://"+u.Host {
		return nil, errors.New("invalid HTTP API configuration")
	}
	if cfg.SandboxCheckout && (cfg.Audience != Customer || u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") {
		return nil, errors.New("sandbox checkout requires a local customer origin")
	}
	cfg.TrustedProxyIPs = slices.Clone(cfg.TrustedProxyIPs)
	for _, ip := range cfg.TrustedProxyIPs {
		if !validSource(ip) || ip.Is4In6() {
			return nil, errors.New("invalid trusted proxy address")
		}
	}
	if cfg.TLS != nil && !*cfg.TLS && len(cfg.TrustedProxyIPs) == 0 {
		return nil, errors.New("plain HTTP listeners require at least one trusted HTTPS proxy")
	}
	cfg.Key = bytes.Clone(cfg.Key)
	s := &server{Config: cfg}
	routes := http.NewServeMux()
	switch s.Audience {
	case Staff:
		s.cookie = "__Host-console"
		s.route(routes, "POST /api/v1/admin/auth/sessions", false, s.login)
		s.route(routes, "POST /api/v1/admin/auth/mfa", false, s.verifyLogin)
		s.route(routes, "GET /api/v1/admin/me", true, s.profile)
		s.route(routes, "POST /api/v1/admin/me/mfa/challenges", true, s.beginMFA)
		s.route(routes, "POST /api/v1/admin/me/mfa", true, s.changeMFA)
		s.route(routes, "POST /api/v1/admin/me/password-changes", true, s.changePassword)
		s.route(routes, "DELETE /api/v1/admin/auth/sessions/{id}", true, s.logout)
		s.route(routes, "GET /api/v1/admin/customers", true, customerStaff(s.adminCustomers))
		s.route(routes, "GET /api/v1/admin/customers/{id}", true, customerStaff(s.adminCustomer))
		s.route(routes, "PATCH /api/v1/admin/customers/{id}", true, customerStaff(s.customerChange("profile")))
		s.route(routes, "POST /api/v1/admin/customers/{id}/suspensions", true, customerStaff(s.customerChange("suspend")))
		s.route(routes, "POST /api/v1/admin/customers/{id}/resumptions", true, customerStaff(s.customerChange("resume")))
		s.route(routes, "POST /api/v1/admin/customers/{id}/session-revocations", true, customerStaff(s.customerChange("revoke_sessions")))
		s.route(routes, "GET /api/v1/admin/products", true, catalogStaff(s.products))
		s.route(routes, "POST /api/v1/admin/products", true, catalogStaff(s.createProduct))
		s.route(routes, "GET /api/v1/admin/products/{id}", true, catalogStaff(s.product))
		s.route(routes, "GET /api/v1/admin/products/{id}/versions", true, catalogStaff(s.productVersions))
		s.route(routes, "POST /api/v1/admin/products/{id}/versions", true, catalogStaff(s.createProductVersion))
		s.route(routes, "POST /api/v1/admin/products/{id}/publications", true, catalogStaff(s.publishProduct))
		s.route(routes, "GET /api/v1/admin/orders", true, s.adminOrders)
		s.route(routes, "GET /api/v1/admin/payments", true, s.adminPayments)
		s.route(routes, "GET /api/v1/admin/refunds", true, financeStaff(s.adminRefunds))
		s.route(routes, "POST /api/v1/admin/refunds", true, financeStaff(s.adminCreateRefund))
		s.route(routes, "POST /api/v1/admin/refunds/{id}/reviews", true, financeStaff(s.adminReviewRefund))
		s.route(routes, "POST /api/v1/admin/refunds/{id}/submissions", true, financeStaff(s.adminSubmitRefund))
		s.route(routes, "GET /api/v1/admin/payment-channels", true, financeStaff(s.adminPaymentChannels))
		s.route(routes, "POST /api/v1/admin/payment-channels", true, financeStaff(s.adminCreatePaymentChannel))
		s.route(routes, "GET /api/v1/admin/reconciliations", true, financeStaff(s.adminReconciliations))
		s.route(routes, "POST /api/v1/admin/reconciliations", true, financeStaff(s.adminCreateReconciliation))
		s.route(routes, "GET /api/v1/public/node-installer", false, s.publicNodeInstaller)
		s.route(routes, "GET /api/v1/public/control-ca.pem", false, s.publicMachineCA)
		if s.Fleet != nil {
			s.route(routes, "GET /api/v1/admin/machines", true, machineOnly(s.machines))
			s.route(routes, "GET /api/v1/admin/machines/summary", true, machineOnly(s.machineSummary))
			s.route(routes, "PATCH /api/v1/admin/machines/{id}", true, machineOnly(s.updateMachine))
			s.route(routes, "GET /api/v1/admin/machines/{id}/resources", true, machineOnly(s.machineResources))
			s.route(routes, "PUT /api/v1/admin/machines/{id}/resources", true, machineOnly(s.configureMachine))
			s.route(routes, "GET /api/v1/admin/machines/{id}/deployments", true, machineOnly(s.machineDeployments))
			s.route(routes, "POST /api/v1/admin/machines", true, machineOnly(s.createMachine))
			s.route(routes, "GET /api/v1/admin/machines/discovery-tokens", true, machineOnly(s.discoveryTokens))
			s.route(routes, "POST /api/v1/admin/machines/discovery-tokens", true, machineOnly(s.createDiscoveryToken))
			s.route(routes, "POST /api/v1/admin/machines/discovery-tokens/{id}/revocations", true, machineOnly(s.revokeDiscoveryToken))
			s.route(routes, "GET /api/v1/admin/machines/{id}", true, machineOnly(s.machine))
			s.route(routes, "GET /api/v1/admin/machines/{id}/history", true, machineOnly(s.machineHistory))
			s.route(routes, "POST /api/v1/admin/machines/{id}/enrollments", true, machineOnly(s.issueEnrollment))
			s.route(routes, "POST /api/v1/admin/machines/{id}/drain", true, machineOnly(s.drainMachine))
			s.route(routes, "POST /api/v1/admin/machines/{id}/undrain", true, machineOnly(s.undrainMachine))
			s.route(routes, "POST /api/v1/admin/machines/{id}/revocations", true, machineOnly(s.revokeMachine))
			s.route(routes, "POST /api/v1/admin/machines/{id}/probes", true, machineOnly(s.startProbe))
			s.route(routes, "GET /api/v1/admin/machines/{id}/probes/{job}", true, machineOnly(s.probeStatus))
		}
		if s.Provision != nil {
			s.route(routes, "GET /api/v1/admin/proxy/machines", true, proxyStaff(s.proxyMachines))
			s.route(routes, "PUT /api/v1/admin/proxy/machines/{machine}/egress", true, proxyStaff(s.selectEgress))
			s.route(routes, "GET /api/v1/admin/proxy/egress-pools", true, proxyStaff(s.egressPools))
			s.route(routes, "POST /api/v1/admin/proxy/egress-pools", true, proxyStaff(s.createEgressPool))
			s.route(routes, "DELETE /api/v1/admin/proxy/egress-pools/{pool}", true, proxyStaff(s.removeEgress))
			s.route(routes, "GET /api/v1/admin/proxy/egress-pools/{pool}/members", true, proxyStaff(s.egressMembers))
			s.route(routes, "POST /api/v1/admin/proxy/egress-pools/{pool}/members", true, proxyStaff(s.addEgressMember))
			s.route(routes, "DELETE /api/v1/admin/proxy/egress-pools/{pool}/members/{id}", true, proxyStaff(s.removeEgress))
			s.route(routes, "GET /api/v1/admin/proxy/nodes", true, proxyStaff(s.proxyNodes))
			s.route(routes, "PUT /api/v1/admin/proxy/nodes/{id}", true, proxyStaff(s.proxyUpdateNode))
			s.route(routes, "POST /api/v1/admin/proxy/nodes/{id}/migrations", true, proxyStaff(s.proxyMigrateNode))
			s.route(routes, "GET /api/v1/admin/proxy/services", true, proxyStaff(s.proxyServices))
			s.route(routes, "PUT /api/v1/admin/proxy/groups/{id}", true, proxyStaff(s.proxyUpdateGroup))
			s.route(routes, "PATCH /api/v1/admin/proxy/services/{id}", true, proxyStaff(s.proxyUpdateService))
			s.route(routes, "POST /api/v1/admin/proxy/services", true, proxyStaff(s.proxyCreateService))
			s.route(routes, "GET /api/v1/admin/proxy/endpoints", true, proxyStaff(s.proxyEndpoints))
			s.route(routes, "POST /api/v1/admin/proxy/endpoints", true, proxyStaff(s.proxyCreateEndpoint))
			s.route(routes, "PUT /api/v1/admin/proxy/endpoints/{id}/address", true, proxyStaff(s.proxyUpdateEndpointAddress))
			s.route(routes, "GET /api/v1/admin/proxy/groups", true, proxyStaff(s.proxyGroups))
			s.route(routes, "POST /api/v1/admin/proxy/groups", true, proxyStaff(s.proxyCreateGroup))
			s.route(routes, "GET /api/v1/admin/proxy/entitlements", true, proxyStaff(s.proxyEntitlements))
			s.route(routes, "GET /api/v1/admin/proxy/entitlements/{entitlement}/quota", true, proxyStaff(s.proxyEntitlementQuota))
			s.route(routes, "GET /api/v1/admin/proxy/entitlements/{entitlement}/rights", true, proxyStaff(s.proxyRights))
			s.route(routes, "DELETE /api/v1/admin/proxy/entitlements/{entitlement}/rights/{id}", true, proxyStaff(s.proxyRevokeRight))
			s.route(routes, "POST /api/v1/admin/proxy/entitlements/{entitlement}/rights", true, proxyStaff(s.proxyGrantRight))
			s.route(routes, "POST /api/v1/admin/proxy/machines/{machine}/releases", true, proxyStaff(s.proxyCreateRelease))
			s.route(routes, "GET /api/v1/admin/proxy/machines/{machine}/releases", true, proxyStaff(s.proxyLatestRelease))
		}
		if s.Metering != nil {
			s.route(routes, "GET /api/v1/admin/proxy/usage", true, proxyStaff(s.adminProxyUsage))
		}
		if s.Support != nil {
			s.route(routes, "GET /api/v1/admin/notices", true, s.adminPublications(support.Notice))
			s.route(routes, "POST /api/v1/admin/notices", true, s.publishArticle(support.Notice))
			s.route(routes, "DELETE /api/v1/admin/notices/{id}", true, s.withdrawArticle(support.Notice))
			s.route(routes, "GET /api/v1/admin/knowledge", true, s.adminPublications(support.Knowledge))
			s.route(routes, "POST /api/v1/admin/knowledge", true, s.publishArticle(support.Knowledge))
			s.route(routes, "DELETE /api/v1/admin/knowledge/{id}", true, s.withdrawArticle(support.Knowledge))
			s.route(routes, "GET /api/v1/admin/notifications", true, s.adminPublications(support.Notification))
			s.route(routes, "POST /api/v1/admin/notifications", true, s.publishArticle(support.Notification))
			s.route(routes, "DELETE /api/v1/admin/notifications/{id}", true, s.withdrawArticle(support.Notification))
			s.route(routes, "GET /api/v1/admin/tickets", true, supportStaff(s.adminTickets))
			s.route(routes, "GET /api/v1/admin/tickets/{id}", true, supportStaff(s.adminTicket))
			s.route(routes, "POST /api/v1/admin/tickets/{id}/messages", true, supportStaff(s.adminTicketMessage))
			s.route(routes, "POST /api/v1/admin/tickets/{id}/closures", true, supportStaff(s.adminCloseTicket))
		}
		if s.Settings != nil {
			s.route(routes, "GET /api/v1/admin/settings/control", true, superadminOnly(s.getControl))
			s.route(routes, "PUT /api/v1/admin/settings/control", true, superadminOnly(s.saveControl))
			s.route(routes, "GET /api/v1/admin/settings/smtp", true, superadminOnly(s.smtpSettings))
			s.route(routes, "PUT /api/v1/admin/settings/smtp", true, superadminOnly(s.updateSMTPSettings))
			s.route(routes, "GET /api/v1/admin/settings/subscription-delivery", true, superadminOnly(s.subscriptionDeliverySettings))
			s.route(routes, "PUT /api/v1/admin/settings/subscription-delivery", true, superadminOnly(s.updateSubscriptionDeliverySettings))
		}
		if s.Routing != nil {
			s.route(routes, "GET /api/v1/admin/bgp/approval-policy", true, networkStaff(s.bgpApprovalPolicy))
			s.route(routes, "GET /api/v1/admin/security", true, superadminOnly(s.securityOverview))
			s.route(routes, "POST /api/v1/admin/security", true, superadminOnly(s.securityChange))
			s.route(routes, "PUT /api/v1/admin/bgp/approval-policy", true, superadminOnly(s.bgpSetApprovalPolicy))
			s.route(routes, "GET /api/v1/admin/bgp/machines", true, networkStaff(s.bgpMachines))
			s.route(routes, "GET /api/v1/admin/bgp/peers", true, networkStaff(s.bgpPeers))
			s.route(routes, "GET /api/v1/admin/bgp/routes", true, networkStaff(s.bgpRoutes))
			s.route(routes, "GET /api/v1/admin/bgp/topology", true, networkStaff(s.bgpTopology))
			s.route(routes, "POST /api/v1/admin/bgp/topology/preview", true, networkStaff(s.bgpPreviewFabric))
			s.route(routes, "POST /api/v1/admin/bgp/anycast/preview", true, networkStaff(s.bgpPreviewAnycast))
			s.route(routes, "GET /api/v1/admin/bgp/changes", true, networkStaff(s.bgpChanges))
			s.route(routes, "POST /api/v1/admin/bgp/changes", true, networkStaff(s.bgpCreateChange))
			s.route(routes, "POST /api/v1/admin/bgp/changes/{change}/plans", true, networkStaff(s.bgpPreview))
			s.route(routes, "POST /api/v1/admin/bgp/changes/{change}/approvals", true, networkStaff(s.bgpApproveChange))
			s.route(routes, "POST /api/v1/admin/bgp/changes/{change}/releases", true, networkStaff(s.bgpPublishRelease))
			s.route(routes, "POST /api/v1/admin/bgp/changes/{change}/rollbacks", true, networkStaff(s.bgpRollback))
			s.route(routes, "GET /api/v1/admin/bgp/health", true, networkStaff(s.bgpHealth))
			s.route(routes, "GET /api/v1/admin/bgp/authorizations", true, networkStaff(s.bgpAuthorizations))
			s.route(routes, "POST /api/v1/admin/bgp/authorizations", true, networkStaff(s.bgpAuthorizePrefix))
			s.route(routes, "POST /api/v1/admin/bgp/links", true, networkStaff(s.bgpCreateLink))
		}
		if s.CDN != nil {
			s.route(routes, "GET /api/v1/admin/cdn/certificates", true, cdnStaff(s.cdnCertificates))
			s.route(routes, "POST /api/v1/admin/cdn/certificates", true, cdnStaff(s.cdnCreateCertificate))
			s.route(routes, "GET /api/v1/admin/cdn/sites", true, cdnStaff(s.cdnAdminSites))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}", true, cdnStaff(s.cdnSite))
			s.route(routes, "GET /api/v1/admin/cdn/entitlements", true, cdnStaff(s.cdnAdminGrants))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/verifications", true, cdnStaff(s.cdnVerifyDomain))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/domains", true, cdnStaff(s.cdnAddDomain))
			s.route(routes, "POST /api/v1/admin/cdn/sites", true, cdnStaff(s.cdnCreateSite))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/deployment", true, cdnStaff(s.cdnSiteDeployment))
			s.route(routes, "PATCH /api/v1/admin/cdn/sites/{site}", true, cdnStaff(s.cdnUpdateSite))
			s.route(routes, "PUT /api/v1/admin/cdn/sites/{site}/origins", true, cdnStaff(s.cdnPutOrigins))
			s.route(routes, "PUT /api/v1/admin/cdn/sites/{site}/waf", true, cdnStaff(s.cdnPutWAF))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/versions", true, cdnStaff(s.cdnVersions))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/releases", true, cdnStaff(s.cdnPublishSite))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/rollbacks", true, cdnStaff(s.cdnRollbackSite))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/purges", true, cdnStaff(s.cdnPurge))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/prefetches", true, cdnStaff(s.cdnPrefetch))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/cache-jobs", true, cdnStaff(s.cdnAdminCacheJobs))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/placement", true, cdnStaff(s.cdnPlacement))
			s.route(routes, "PUT /api/v1/admin/cdn/sites/{site}/placement", true, cdnStaff(s.cdnPutPlacement))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/replicas", true, cdnStaff(s.cdnListReplicas))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/replicas", true, cdnStaff(s.cdnReplicate))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/replicas/publish", true, cdnStaff(s.cdnPublishReplicas))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/waf", true, cdnStaff(s.cdnAdminSiteWAF))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/analytics", true, cdnStaff(s.cdnAdminSiteAnalytics))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/access-logs", true, cdnStaff(s.cdnAdminSiteAccessLogs))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/cache-summary", true, cdnStaff(s.cdnAdminSiteCacheSummary))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/waf-events", true, cdnStaff(s.cdnWAFEvents))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/waf-stats", true, cdnStaff(s.cdnWAFStats))
			s.route(routes, "GET /api/v1/admin/cdn/clusters", true, cdnStaff(s.cdnClusters))
			s.route(routes, "PUT /api/v1/admin/cdn/pools/{pool}/cluster", true, cdnStaff(s.cdnPutCluster))
			s.route(routes, "GET /api/v1/admin/cdn/sites/{site}/clusters", true, cdnStaff(s.cdnDistribution))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/clusters/preview", true, cdnStaff(s.cdnPreviewDistribution))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/clusters/apply", true, cdnStaff(s.cdnApplyDistribution))
			s.route(routes, "POST /api/v1/admin/cdn/sites/{site}/clusters/drain", true, cdnStaff(s.cdnConfirmDistributionDrain))
			s.route(routes, "GET /api/v1/admin/cdn/pools", true, cdnStaff(s.cdnAdminPools))
			s.route(routes, "POST /api/v1/admin/cdn/pools", true, cdnStaff(s.cdnCreatePool))
			s.route(routes, "GET /api/v1/admin/cdn/waf-templates", true, cdnStaff(s.cdnAdminWAFPolicies))
			s.route(routes, "POST /api/v1/admin/cdn/waf-templates", true, cdnStaff(s.cdnCreateWAFPolicy))
			s.route(routes, "GET /api/v1/admin/cdn/machines", true, cdnStaff(s.cdnMachines))
			s.route(routes, "POST /api/v1/admin/cdn/machines/{machine}/releases", true, cdnStaff(s.cdnCreateRelease))
			s.route(routes, "GET /api/v1/admin/cdn/machines/{machine}/releases", true, cdnStaff(s.cdnLatestRelease))
		}
	case Customer:
		s.cookie = "__Host-portal"
		s.route(routes, "POST /api/v1/hooks/payments/{channel}", false, s.paymentWebhook)
		s.route(routes, "POST /api/v1/auth/email-challenges", false, s.challenge)
		s.route(routes, "POST /api/v1/auth/registrations", false, s.register)
		s.route(routes, "POST /api/v1/auth/recoveries", false, s.recoverPassword)
		s.route(routes, "POST /api/v1/me/password-changes", true, s.changePassword)
		s.route(routes, "GET /api/v1/me/sessions", true, s.customerSessions)
		s.route(routes, "POST /api/v1/auth/sessions", false, s.login)
		s.route(routes, "POST /api/v1/auth/mfa", false, s.verifyLogin)
		s.route(routes, "POST /api/v1/me/mfa/challenges", true, s.beginMFA)
		s.route(routes, "POST /api/v1/me/mfa", true, s.changeMFA)
		s.route(routes, "GET /api/v1/me", true, s.profile)
		s.route(routes, "PATCH /api/v1/me", true, s.customerChange("profile"))
		s.route(routes, "DELETE /api/v1/me/sessions/{id}", true, s.logout)
		s.route(routes, "GET /api/v1/public/catalog", false, s.catalog)
		s.route(routes, "GET /api/v1/public/node-installer", false, s.publicNodeInstaller)
		s.route(routes, "GET /api/v1/public/control-ca.pem", false, s.publicMachineCA)
		s.route(routes, "GET /api/v1/organizations", true, s.organizations)
		s.route(routes, "GET /api/v1/organizations/{org}/projects", true, s.projects)
		s.route(routes, "POST /api/v1/organizations/{org}/projects", true, s.createOrganizationProject)
		s.route(routes, "GET /api/v1/organizations/{org}/members", true, s.organizationMembers)
		s.route(routes, "POST /api/v1/organizations/{org}/members", true, s.addOrganizationMember)
		s.route(routes, "PATCH /api/v1/organizations/{org}/members/{id}", true, s.setOrganizationMemberRole)
		s.route(routes, "DELETE /api/v1/organizations/{org}/members/{id}", true, s.removeOrganizationMember)
		s.route(routes, "GET /api/v1/organizations/{org}/projects/{project}/roles", true, s.organizationProjectRoles)
		s.route(routes, "PUT /api/v1/organizations/{org}/projects/{project}/roles/{id}", true, s.setOrganizationProjectRole)
		s.route(routes, "DELETE /api/v1/organizations/{org}/projects/{project}/roles/{id}", true, s.removeOrganizationProjectRole)
		s.route(routes, "POST /api/v1/organizations/{org}/quotes", true, s.quote)
		s.route(routes, "POST /api/v1/organizations/{org}/orders", true, s.place)
		s.route(routes, "GET /api/v1/organizations/{org}/orders", true, s.orders)
		s.route(routes, "GET /api/v1/organizations/{org}/orders/{id}", true, s.detail)
		s.route(routes, "POST /api/v1/organizations/{org}/orders/{id}/cancellations", true, s.cancelOrder)
		s.route(routes, "GET /api/v1/organizations/{org}/contracts", true, s.contracts)
		s.route(routes, "POST /api/v1/organizations/{org}/contracts/{id}/renewals", true, s.renewContract)
		s.route(routes, "POST /api/v1/organizations/{org}/contracts/{id}/renewal-mandates", true, s.configureRenewalMandate)
		s.route(routes, "PATCH /api/v1/organizations/{org}/contracts/{id}", true, s.setContractAutoRenew)
		s.route(routes, "GET /api/v1/organizations/{org}/transactions", true, s.transactions)
		s.route(routes, "GET /api/v1/organizations/{org}/refunds", true, s.refunds)
		s.route(routes, "POST /api/v1/organizations/{org}/orders/{id}/refund-requests", true, s.requestRefund)
		s.route(routes, "GET /api/v1/organizations/{org}/payment-methods", true, s.paymentMethods)
		s.route(routes, "POST /api/v1/organizations/{org}/orders/{id}/checkout", true, s.checkout)
		s.route(routes, "GET /api/v1/projects/{project}/entitlements", true, s.rights)
		if s.Metering != nil {
			s.route(routes, "GET /api/v1/projects/{project}/usage", true, s.projectUsage)
			s.route(routes, "GET /api/v1/projects/{project}/proxy/usage", true, s.projectProxyUsage)
		}
		if s.Support != nil {
			s.route(routes, "GET /api/v1/public/knowledge", false, s.knowledge)
			s.route(routes, "GET /api/v1/me/notices", true, s.inbox)
			s.route(routes, "POST /api/v1/me/notices/{id}/reads", true, s.markRead)
			s.route(routes, "GET /api/v1/me/notification-preferences", true, s.notificationPreferences)
			s.route(routes, "POST /api/v1/me/notification-preferences", true, s.setNotificationPreferences)
			s.route(routes, "GET /api/v1/projects/{project}/tickets", true, s.tickets)
			s.route(routes, "POST /api/v1/projects/{project}/tickets", true, s.createTicket)
			s.route(routes, "GET /api/v1/projects/{project}/tickets/{id}", true, s.ticket)
			s.route(routes, "POST /api/v1/projects/{project}/tickets/{id}/messages", true, s.ticketMessage)
			s.route(routes, "POST /api/v1/projects/{project}/tickets/{id}/closures", true, s.closeTicket)
		}
		s.route(routes, "GET /api/v1/projects/{project}/proxy/logins", true, s.forwardLogins)
		s.route(routes, "POST /api/v1/projects/{project}/proxy/logins", true, s.createForwardLogin)
		s.route(routes, "POST /api/v1/projects/{project}/proxy/logins/{id}/rotations", true, s.rotateForwardLogin)
		s.route(routes, "DELETE /api/v1/projects/{project}/proxy/logins/{id}", true, s.revokeForwardLogin)
		s.route(routes, "PUT /api/v1/projects/{project}/proxy/logins/{id}/access-policy", true, s.updateForwardAccessPolicy)
		if s.Subscription != nil {
			s.route(routes, "GET /api/v1/projects/{project}/proxy/subscriptions", true, s.proxySubscriptions)
			s.route(routes, "POST /api/v1/projects/{project}/proxy/subscriptions", true, s.createProxySubscription)
			s.route(routes, "POST /api/v1/projects/{project}/proxy/subscriptions/{id}/rotations", true, s.rotateProxySubscription)
			s.route(routes, "DELETE /api/v1/projects/{project}/proxy/subscriptions/{id}", true, s.revokeProxySubscription)
			s.route(routes, "PUT /api/v1/projects/{project}/proxy/subscriptions/{id}/access-policy", true, s.updateSubscriptionAccessPolicy)
			s.route(routes, "GET /s/{token}", false, s.subscriptionToken)
		}
		if s.CDN != nil {
			s.route(routes, "GET /api/v1/projects/{project}/cdn/dns/connections", true, s.cdnDNSConnections)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/dns/connections", true, s.cdnCreateDNSConnection)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/dns/records", true, s.cdnApplyDNSRecord)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/waf-policies", true, s.cdnProjectWAFPolicies)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites", true, s.cdnSites)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites", true, s.cdnCreateSite)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}", true, s.cdnSite)
			s.route(routes, "PATCH /api/v1/projects/{project}/cdn/sites/{site}", true, s.cdnUpdateSite)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites/{site}/domains", true, s.cdnAddDomain)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites/{site}/verifications", true, s.cdnVerifyDomain)
			s.route(routes, "PUT /api/v1/projects/{project}/cdn/sites/{site}/origins", true, s.cdnPutOrigins)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/versions", true, s.cdnVersions)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/deployment", true, s.cdnSiteDeployment)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/regions", true, s.cdnSiteRegions)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites/{site}/releases", true, s.cdnPublishSite)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites/{site}/rollbacks", true, s.cdnRollbackSite)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites/{site}/prefetches", true, s.cdnPrefetch)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/steering", true, s.cdnSteering)
			s.route(routes, "PUT /api/v1/projects/{project}/cdn/sites/{site}/steering/{claim}", true, s.configureCDNSteering)
			s.route(routes, "DELETE /api/v1/projects/{project}/cdn/sites/{site}/steering/{claim}", true, s.disableCDNSteering)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites/{site}/steering/{claim}/reconcile", true, s.reconcileCDNSteering)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/analytics", true, s.cdnSiteAnalytics)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/access-logs", true, s.cdnSiteAccessLogs)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/waf-events", true, s.cdnWAFEvents)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/waf-stats", true, s.cdnWAFStats)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/waf", true, s.cdnSiteWAF)
			s.route(routes, "PUT /api/v1/projects/{project}/cdn/sites/{site}/waf", true, s.cdnPutWAF)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites/{site}/purges", true, s.cdnPurge)
			s.route(routes, "GET /api/v1/projects/{project}/cdn/sites/{site}/certificates", true, s.cdnSiteCertificates)
			s.route(routes, "POST /api/v1/projects/{project}/cdn/sites/{site}/certificates", true, s.cdnIssueCertificate)
		}
	default:
		return nil, errors.New("invalid audience")
	}
	assets := http.FileServerFS(cfg.Static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; base-uri 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		if s.Audience == Customer && s.Subscription != nil && s.isTrustedHTTPS(r) {
			if cfg := s.loadSubscriptionDelivery(r.Context()); len(cfg.Domains) > 0 && cfg.MatchHost(r.Host) {
				w.Header().Del("Content-Security-Policy")
				if r.Method == http.MethodGet {
					if token, ok := cfg.ExtractTokenForHost(r.Host, r.URL); ok {
						s.serveSubscriptionToken(w, r, token, cfg)
						return
					}
				}
				writeSilentNotFound(w)
				return
			}
		}
		if RequestOrigin(r, s.Origin, s.tlsEnabled(), s.TrustedProxyIPs) == "" {
			http.Error(w, "misdirected request", 421)
			return
		}
		if s.Origin != "" && !strings.HasPrefix(u.Host, "localhost") && !strings.HasPrefix(u.Host, "127.0.0.1") {
			w.Header().Set("Strict-Transport-Security", "max-age=86400")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/s/") {
			routes.ServeHTTP(w, r)
			return
		}
		if s.Audience == Customer && s.Subscription != nil && r.Method == http.MethodGet {
			if cfg := s.loadSubscriptionDelivery(r.Context()); len(cfg.Domains) == 0 && !cfg.DisablePortalPath && cfg.NormalizedPathTemplate() != platformsettings.DefaultSubscriptionPathTemplate {
				if token, ok := cfg.ExtractTokenForHost("", r.URL); ok {
					s.serveSubscriptionToken(w, r, token, cfg)
					return
				}
			}
		}
		if cfg.Static == nil || r.Method != "GET" && r.Method != "HEAD" {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name != "" {
			stat, err := fs.Stat(cfg.Static, name)
			if err != nil || stat.IsDir() {
				if !strings.Contains(r.Header.Get("Accept"), "text/html") || strings.HasPrefix(name, "assets/") {
					http.NotFound(w, r)
					return
				}
				r.URL.Path = "/"
			}
		}
		assets.ServeHTTP(w, r)
	}), nil
}

func (s *server) tlsEnabled() bool {
	return s.TLS == nil || *s.TLS
}

func (s *server) route(mux *http.ServeMux, pattern string, auth bool, op operation) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		id := make([]byte, 16)
		if _, e := rand.Read(id); e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		req := &request{w: w, Request: r, requestID: hex.EncodeToString(id)}
		w.Header().Set("X-Request-ID", req.requestID)
		data, err := s.process(req, auth, op)
		if err != nil {
			p := classify(err)
			w.Header().Set("Content-Type", "application/problem+json")
			if p.status == 429 {
				w.Header().Set("Retry-After", "60")
			}
			w.WriteHeader(p.status)
			data = map[string]any{"code": p.code, "detail": p.detail, "request_id": req.requestID, "retryable": p.status == 429 || p.status == 503}
		} else if _, ok := data.(silentNotFoundResponse); ok {
			writeSilentNotFound(w)
			return
		} else if response, ok := data.(textResponse); ok {
			w.Header().Set("Content-Type", response.contentType)
			_, _ = w.Write([]byte(response.body))
			return
		} else {
			w.Header().Set("Content-Type", "application/json")
			if response, ok := data.(acceptedResponse); ok {
				w.WriteHeader(http.StatusAccepted)
				data = response.body
			}
		}
		_ = json.NewEncoder(w).Encode(data)
	})
}

func classify(err error) problem {
	var p problem
	switch {
	case errors.As(err, &p):
		return p
	case errors.Is(err, dbwriter.ErrUnavailable), errors.Is(err, driver.ErrBadConn):
		return problem{503, "service_unavailable", "服务暂时不可用，请稍后重试"}
	case errors.Is(err, platformsettings.ErrNotConfigured):
		return problem{503, "settings_unavailable", "平台邮件设置尚未配置"}
	case errors.Is(err, identity.ErrThrottled):
		return rateLimited
	case errors.Is(err, commerce.ErrCatalogRevision):
		return problem{412, "precondition_failed", "商品已更新，请刷新后重试"}
	case errors.Is(err, identity.ErrStaleProfile):
		return problem{412, "precondition_failed", "账户已更新，请刷新后重试"}
	case errors.Is(err, identity.ErrCustomerMissing):
		return problem{404, "not_found", "客户账户不存在"}
	case errors.Is(err, identity.ErrCustomerForbidden):
		return forbidden
	case errors.Is(err, identity.ErrDenied):
		return problem{401, "invalid_credentials", "身份信息或验证码无效"}
	case errors.Is(err, identity.ErrInvalid), errors.Is(err, commerce.ErrInvalid), errors.Is(err, fleet.ErrInvalid):
		return invalid
	case errors.Is(err, cdn.ErrInvalid), errors.Is(err, metering.ErrInvalid), errors.Is(err, routing.ErrInvalid):
		return invalid
	case errors.Is(err, subscription.ErrInvalid), errors.Is(err, provision.ErrInvalid), errors.Is(err, tenancy.ErrInvalid), errors.Is(err, support.ErrInvalid):
		return invalid
	case errors.Is(err, identity.ErrDelivery):
		return problem{422, "verification_delivery_failed", "验证码发送失败，请检查 SMTP 配置和收件邮箱。"}
	case errors.Is(err, platformsettings.ErrDelivery):
		return problem{422, "smtp_test_failed", "SMTP 测试失败，未保存更改。请检查服务器、隐式 TLS 端口、认证信息和发件邮箱。"}
	case errors.Is(err, platformsettings.ErrInvalid):
		return invalid
	case errors.Is(err, commerce.ErrDenied), errors.Is(err, fleet.ErrDenied), errors.Is(err, cdn.ErrDenied),
		errors.Is(err, metering.ErrDenied), errors.Is(err, routing.ErrDenied):
		return forbidden
	case errors.Is(err, subscription.ErrDenied), errors.Is(err, provision.ErrDenied), errors.Is(err, tenancy.ErrDenied), errors.Is(err, support.ErrDenied):
		return forbidden
	case errors.Is(err, platformsettings.ErrRevision):
		return problem{412, "precondition_failed", "平台设置已更新，请刷新后重试"}
	case errors.Is(err, commerce.ErrNotFound), errors.Is(err, fleet.ErrNotFound), errors.Is(err, cdn.ErrNotFound),
		errors.Is(err, metering.ErrNotFound), errors.Is(err, routing.ErrNotFound):
		return problem{404, "not_found", "资源不存在"}
	case errors.Is(err, subscription.ErrNotFound):
		return problem{404, "subscription_unavailable", "订阅不存在或链接已失效"}
	case errors.Is(err, provision.ErrNotFound), errors.Is(err, tenancy.ErrNotFound), errors.Is(err, support.ErrNotFound):
		return problem{404, "not_found", "资源不存在"}
	case errors.Is(err, cdn.ErrPrecondition):
		return problem{412, "precondition_failed", "站点版本条件不匹配"}
	case errors.Is(err, proxycontrol.ErrPolicyRevision):
		return problem{412, "precondition_failed", "访问策略已被更新，请刷新后重试"}
	case errors.Is(err, cdn.ErrRegionalOverlap):
		return problem{422, "regional_prefix_overlap", "不同区域使用了相同或重叠的宣告前缀，不能按独立区域选路。"}
	case errors.Is(err, routing.ErrDisconnected):
		return problem{422, "backbone_disconnected", "所选骨干链路无法连通所有路由器，请增加链路或调整成员。"}
	case errors.Is(err, routing.ErrPolicyRevision):
		return problem{412, "precondition_failed", "配置已更新，请刷新后重试"}
	case errors.Is(err, routing.ErrLinkedRollback):
		return problem{409, "linked_rollback_required", "回滚涉及 WireGuard 链路，请创建双端草案并协同发布"}
	case errors.Is(err, cdn.ErrConflict), errors.Is(err, routing.ErrConflict):
		return problem{409, "conflict", "记录已存在或请求冲突"}
	case errors.Is(err, proxycontrol.ErrRevisionExhausted), errors.Is(err, subscription.ErrConflict), errors.Is(err, provision.ErrConflict), errors.Is(err, tenancy.ErrConflict), errors.Is(err, support.ErrConflict):
		return problem{409, "conflict", "记录已存在或请求冲突"}
	case errors.Is(err, subscription.ErrExpired):
		return problem{410, "subscription_expired", "订阅已过期"}
	case errors.Is(err, subscription.ErrUnavailable):
		return problem{409, "subscription_unavailable", "订阅当前不可用"}
	case errors.Is(err, subscription.ErrNoReadyEndpoints):
		return problem{409, "no_ready_endpoints", "当前没有可用的订阅线路"}
	case errors.Is(err, fleet.ErrPrecondition):
		return problem{412, "revision_mismatch", "节点信息已变更，请刷新后重试"}
	case errors.Is(err, provision.ErrPrecondition):
		return problem{412, "precondition_failed", "代理配置版本条件不匹配"}
	case errors.Is(err, commerce.ErrExpired):
		return problem{409, "quote_expired", "报价已过期，请重新报价"}
	case errors.Is(err, identity.ErrConflict), errors.Is(err, commerce.ErrConflict), errors.Is(err, fleet.ErrConflict):
		return problem{409, "conflict", "记录已存在或请求冲突"}
	default:
		return problem{500, "internal_error", "操作失败，请使用请求编号联系管理员"}
	}
}

func (s *server) process(r *request, auth bool, op operation) (any, error) {
	write := r.Method != "GET" && r.Method != "HEAD"
	webhook := strings.HasPrefix(r.URL.Path, "/api/v1/hooks/")
	if write {
		origin := RequestOrigin(r.Request, s.Origin, s.tlsEnabled(), s.TrustedProxyIPs)
		if !webhook && (origin == "" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin) {
			return nil, forbidden
		}
		if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
			kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if len(r.Header.Values("Content-Type")) != 1 || err != nil || kind != "application/json" {
				return nil, problem{415, "json_required", "请使用 JSON 请求"}
			}
		}
	}
	if auth {
		c, err := r.Cookie(s.cookie)
		if err != nil {
			return nil, unauthenticated
		}
		r.token = c.Value
		r.principal, err = s.Identity.Authenticate(r.Context(), s.Audience, r.token)
		if errors.Is(err, identity.ErrDenied) || errors.Is(err, identity.ErrInvalid) {
			return nil, unauthenticated
		}
		if err != nil {
			return nil, err
		}
		if write {
			key := r.Header.Get("Idempotency-Key")
			if len(r.Header.Values("Idempotency-Key")) != 1 || len(key) < 1 || len(key) > 96 || strings.ContainsAny(key, " \t") {
				return nil, invalid
			}
			if len(r.Header.Values("X-CSRF-Token")) != 1 || r.principal.CSRFToken == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(r.principal.CSRFToken)) != 1 {
				return nil, forbidden
			}
		}
	} else if write {
		ip, ok := s.source(r.Request)
		if !ok {
			return nil, invalid
		}
		allowed := false
		if webhook {
			allowed = s.webhookThrottle.allow(ipBucket(ip), time.Now(), 240)
		} else {
			allowed = s.authThrottle.allow(ipBucket(ip), time.Now(), 24)
		}
		if !allowed {
			return nil, rateLimited
		}
	}
	return op(r)
}

func validSource(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
}

// Only an explicitly trusted direct peer may replace the socket address.
// The ingress must overwrite the entire header, never append to a client list.
func (s *server) source(r *http.Request) (netip.Addr, bool) {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	ip := addr.Addr().Unmap()
	if slices.Contains(s.TrustedProxyIPs, ip) {
		values := r.Header.Values("X-Forwarded-For")
		if len(values) != 1 {
			return netip.Addr{}, false
		}
		forwarded, err := netip.ParseAddr(values[0])
		if err != nil {
			return netip.Addr{}, false
		}
		ip = forwarded.Unmap()
	}
	return ip, validSource(ip)
}

func ipBucket(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

// This bounded throttle is local to one listener. An ingress may impose a
// stricter, shared request budget across the whole deployment.
type limiter struct {
	mu     sync.Mutex
	window int64
	counts map[string]int
}

func (l *limiter) allow(key string, now time.Time, maxPerMin int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	slot := now.Unix() / 60
	if l.counts == nil || slot > l.window {
		l.window = slot
		l.counts = make(map[string]int)
	}
	if _, ok := l.counts[key]; !ok && len(l.counts) >= 8192 {
		// Evict lowest-count entries instead of failing closed globally for all callers.
		for k, v := range l.counts {
			if v <= 1 {
				delete(l.counts, k)
			}
			if len(l.counts) < 6144 {
				break
			}
		}
		if len(l.counts) >= 8192 {
			for k := range l.counts {
				delete(l.counts, k)
				if len(l.counts) < 6144 {
					break
				}
			}
		}
	}
	if l.counts[key] >= maxPerMin {
		return false
	}
	l.counts[key]++
	return true
}

func revisionTag(version uint64) string {
	return strconv.Quote(strconv.FormatUint(version, 10))
}

func requiredRevision(r *request, stale error) (uint64, error) {
	tag := r.Header.Get("If-Match")
	if tag == "" {
		return 0, problem{428, "precondition_required", "缺少版本条件"}
	}
	version, err := strconv.ParseUint(strings.Trim(tag, "\""), 10, 64)
	if len(r.Header.Values("If-Match")) != 1 || err != nil || version == 0 || revisionTag(version) != tag {
		return 0, stale
	}
	return version, nil
}

func decode(r *request, out any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(r.w, r.Body, 64<<10))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return problem{413, "body_too_large", "请求体过大"}
		}
		return invalid
	}
	if strictjson.Decode(raw, out) != nil {
		return invalid
	}
	return nil
}

func (s *server) signCursor(r *request, pos string) string {
	mac := hmac.New(sha256.New, s.Key)
	fmt.Fprintf(mac, "cursor\n%s\n%s\n%s\n%s", s.Audience, r.principal.ID, r.URL.Path, pos)
	// Preserve unfiltered cursors and allow a different page size on resume.
	// Filtered cursors can only resume the same result set.
	query := r.URL.Query()
	filters := url.Values{}
	for key, values := range query {
		if key == "limit" || key == "cursor" || len(values) == 0 {
			continue
		}
		filters.Set(key, values[0])
	}
	if len(filters) > 0 {
		fmt.Fprintf(mac, "\nfilters\n%s", filters.Encode())
	}
	return pos + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *server) pagination(r *request) (string, int, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", 0, invalid
	}
	for _, values := range query {
		if len(values) > 1 {
			return "", 0, invalid
		}
	}
	limit := 25
	if query.Has("limit") {
		limit, err = strconv.Atoi(query.Get("limit"))
		if err != nil || limit <= 0 || limit > 100 {
			return "", 0, invalid
		}
	}
	var pos string
	if query.Has("cursor") {
		cur := query.Get("cursor")
		pos, _, _ = strings.Cut(cur, ".")
		if len(pos) == 0 || len(pos) > 32 || !hmac.Equal([]byte(s.signCursor(r, pos)), []byte(cur)) {
			return "", 0, invalid
		}
	}
	return pos, limit, nil
}

// Only bounded, in-memory lists use offset cursors. Database-backed pages
// pass a signed keyset position to rowPage.
func page[T any](s *server, r *request, list []T) (any, error) {
	pos, limit, err := s.pagination(r)
	if err != nil {
		return nil, err
	}
	start := 0
	if pos != "" {
		start, err = strconv.Atoi(pos)
		if err != nil || start < 0 || start > len(list) {
			return nil, invalid
		}
	}
	if list == nil {
		list = []T{}
	}
	end := min(start+limit, len(list))
	result := map[string]any{"items": list[start:end]}
	if end < len(list) {
		result["next_cursor"] = s.signCursor(r, strconv.Itoa(end))
	}
	return result, nil
}

func rowPage[T any](s *server, r *request, fetch func(string, int) ([]T, error), id func(T) string) (any, error) {
	pos, limit, err := s.pagination(r)
	if err != nil {
		return nil, err
	}
	rows, err := fetch(pos, limit)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"items": rows[:min(limit, len(rows))]}
	if len(rows) > limit {
		result["next_cursor"] = s.signCursor(r, id(rows[limit-1]))
	}
	return result, nil
}
