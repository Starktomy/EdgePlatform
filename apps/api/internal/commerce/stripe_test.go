package commerce

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeStripeConfig(t *testing.T, apiBase string) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	secret := []byte("sk_test_edgeplatform")
	webhook := []byte("whsec_edgeplatform_test")
	secretPath := filepath.Join(dir, "secret.key")
	webhookPath := filepath.Join(dir, "webhook.key")
	if err := os.WriteFile(secretPath, secret, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(webhookPath, webhook, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(stripeConfig{SecretKeyFile: secretPath, WebhookSecretFile: webhookPath,
		APIBase: apiBase, SuccessURL: "http://127.0.0.1/success", CancelURL: "http://127.0.0.1/cancel"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "stripe.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path, webhook
}

func signStripePayload(t *testing.T, secret, payload []byte, timestamp time.Time) string {
	t.Helper()
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "%d.", timestamp.Unix())
	mac.Write(payload)
	return "t=" + strconv.FormatInt(timestamp.Unix(), 10) + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

func stripeWebhookPayload(eventID, attemptID, orderID string, amount int64) []byte {
	raw, _ := json.Marshal(map[string]any{
		"id": eventID, "type": "checkout.session.completed",
		"data": map[string]any{"object": map[string]any{
			"id": "cs_test_1", "client_reference_id": attemptID, "payment_intent": "pi_test_1",
			"payment_status": "paid", "amount_total": amount, "currency": "cny",
			"metadata": map[string]string{"attempt_id": attemptID, "order_id": orderID},
		}},
	})
	return raw
}

func TestStripeCheckoutSessionAndWebhookSignature(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/checkout/sessions" ||
			r.Header.Get("Authorization") != "Bearer sk_test_edgeplatform" ||
			r.Header.Get("Idempotency-Key") != "edge-attempt-0123456789abcdef0123456789abcdef" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		values, _ := url.ParseQuery(string(body))
		if values.Get("line_items[0][price_data][unit_amount]") != "2900" ||
			values.Get("metadata[order_id]") != "fedcba9876543210fedcba9876543210" ||
			values.Get("payment_intent_data[metadata][order_id]") != values.Get("metadata[order_id]") ||
			values.Get("payment_intent_data[metadata][attempt_id]") != values.Get("metadata[attempt_id]") {
			http.Error(w, "bad fields", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id":"cs_test_session","url":"%s/hosted/session"}`, "http://"+r.Host)
	}))
	defer server.Close()
	configPath, webhook := writeStripeConfig(t, server.URL)
	provider, err := loadStripeProvider("file:" + configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(provider.secretKey)
	defer clear(provider.webhookSecret)
	attempt := Attempt{ID: "0123456789abcdef0123456789abcdef", OrderID: "fedcba9876543210fedcba9876543210",
		MethodID: "00112233445566778899aabbccddeeff", AmountMinor: "2900", Currency: "CNY", Provider: "stripe"}
	session, err := provider.createCheckout(t.Context(), attempt)
	if err != nil || session.ID != "cs_test_session" || !strings.Contains(session.URL, "/hosted/session") || requests.Load() != 1 {
		t.Fatalf("session = %+v, %v, requests=%d", session, err, requests.Load())
	}
	payload := stripeWebhookPayload("evt_test_1", attempt.ID, attempt.OrderID, 2900)
	signedAt := time.Unix(1_900_000_000, 0)
	provider.now = func() time.Time { return signedAt.Add(5 * time.Second) }
	event, err := provider.verifyWebhook(payload, signStripePayload(t, webhook, payload, signedAt))
	if err != nil || event.EventID != "evt_test_1" || event.AmountMinor != "2900" || event.Currency != "CNY" {
		t.Fatalf("verified event = %+v, %v", event, err)
	}
	if _, err = provider.verifyWebhook(payload, signStripePayload(t, []byte("wrong"), payload, signedAt)); !errors.Is(err, ErrDenied) {
		t.Fatalf("bad signature = %v", err)
	}
	old := signedAt.Add(-paymentWebhookTolerance - time.Second)
	if _, err = provider.verifyWebhook(payload, signStripePayload(t, webhook, payload, old)); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired signature = %v", err)
	}
	conflicting := []byte(strings.Replace(string(payload), `"attempt_id":"`+attempt.ID, `"attempt_id":"`+newID(), 1))
	if _, err := provider.verifyWebhook(conflicting, signStripePayload(t, webhook, conflicting, signedAt)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("conflicting checkout references = %v", err)
	}
}

func TestStripePaymentIntentRequiresFullCollection(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	provider := stripeProvider{webhookSecret: []byte("whsec_local_test"), now: func() time.Time { return now }}
	for _, received := range []int64{-1, 0, 2800, 2901, 2900} {
		object := map[string]any{"id": "pi_receipt", "status": "succeeded", "amount": 2900, "currency": "cny",
			"metadata": map[string]string{"attempt_id": newID(), "order_id": newID()}}
		if received >= 0 {
			object["amount_received"] = received
		}
		payload, err := json.Marshal(map[string]any{"id": "evt_receipt", "type": "payment_intent.succeeded",
			"data": map[string]any{"object": object}})
		if err != nil {
			t.Fatal(err)
		}
		event, err := provider.verifyWebhook(payload, signStripePayload(t, provider.webhookSecret, payload, now))
		if received == 2900 {
			if err != nil || event.AmountMinor != "2900" || event.TransactionID != "pi_receipt" {
				t.Fatalf("full collection = %+v, %v", event, err)
			}
		} else if !errors.Is(err, ErrInvalid) {
			t.Fatalf("unexpected amount_received=%d accepted: %+v, %v", received, event, err)
		}
	}
}

func stripeFailureBody(t *testing.T, eventID, kind, status string, intent stripePaymentIntent) []byte {
	t.Helper()
	intent.Status, intent.AmountReceived = status, 0
	raw, err := json.Marshal(map[string]any{"id": eventID, "type": "payment_intent." + kind,
		"data": map[string]any{"object": intent}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestStripeHostedCheckoutAndSignedBooking(t *testing.T) {
	var sessionRequests atomic.Int32
	var refundRequests, refundLookups atomic.Int32
	stripeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/checkout/sessions":
			sessionRequests.Add(1)
			_, _ = fmt.Fprintf(w, `{"id":"cs_db_session","url":"http://%s/hosted/db-session"}`, r.Host)
		case "/v1/refunds":
			refundRequests.Add(1)
			_ = r.ParseForm()
			if r.Form.Get("payment_intent") != "pi_test_1" || r.Form.Get("amount") != "2900" ||
				!strings.HasPrefix(r.Header.Get("Idempotency-Key"), "edge-refund-") {
				http.Error(w, "invalid refund", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"id":"re_test_1","status":"pending","amount":2900,"payment_intent":"pi_test_1","currency":"cny"}`)
		case "/v1/refunds/re_test_1":
			if r.Method != http.MethodGet || r.Header.Get("Idempotency-Key") != "" {
				t.Error("refund recovery must use GET")
			}
			refundLookups.Add(1)
			_, _ = io.WriteString(w, `{"id":"re_test_1","status":"succeeded","payment_intent":"pi_test_1","amount":2900,"currency":"cny"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer stripeServer.Close()
	configPath, webhookSecret := writeStripeConfig(t, stripeServer.URL)
	db := isolatedDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	svc := New(db)
	if err := svc.SeedCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	plans, err := svc.CatalogPage(ctx, "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	org, project, user, staff := newID(), newID(), newID(), newID()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'stripe')", org)
	exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'default')", project, org)
	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)", user, user+"@example.test")
	exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')", org, user)
	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", staff, staff+"@example.test")
	exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff','finance',UNHEX(REPEAT('00',16)))`, newID(), staff)
	quote, err := svc.Quote(ctx, user, org, newID(), QuoteInput{Currency: "CNY", ProjectID: project,
		Items: []QuoteItem{{PriceID: plans[0].Prices[0].ID, Quantity: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	orderID, err := svc.Place(ctx, user, org, newID(), quote.ID)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := svc.CreatePaymentChannel(ctx, staff, "create-stripe-channel", "stripe", "main", "file:"+configPath)
	if err != nil || channel.Method != "stripe" || channel.State != "enabled" {
		t.Fatalf("create channel = %+v, %v", channel, err)
	}
	channelID := channel.ID
	if replay, err := svc.CreatePaymentChannel(ctx, staff, "create-stripe-channel", "stripe", "main", "file:"+configPath); err != nil || replay.ID != channel.ID {
		t.Fatalf("channel replay = %+v, %v", replay, err)
	}
	methods, err := svc.PaymentMethods(ctx, user, org)
	if err != nil || len(methods) != 1 || methods[0].Provider != "stripe" {
		t.Fatalf("methods = %+v, %v", methods, err)
	}
	if err := os.Rename(configPath, configPath+".offline"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartHostedCheckout(ctx, user, org, orderID, channelID, "stripe-checkout", false); err == nil {
		t.Fatal("missing provider config accepted")
	}
	var attempts int
	if err := db.QueryRow("SELECT COUNT(*) FROM payment_attempts").Scan(&attempts); err != nil || attempts != 0 || sessionRequests.Load() != 0 {
		t.Fatalf("preflight wrote attempts=%d calls=%d error=%v", attempts, sessionRequests.Load(), err)
	}
	if err := os.Rename(configPath+".offline", configPath); err != nil {
		t.Fatal(err)
	}
	attempt, err := svc.StartHostedCheckout(ctx, user, org, orderID, channelID, "stripe-checkout", false)
	if err != nil || attempt.State != "pending" || attempt.Provider != "stripe" || !strings.Contains(attempt.CheckoutURL, "/hosted/db-session") || sessionRequests.Load() != 1 {
		t.Fatalf("hosted checkout = %+v, %v", attempt, err)
	}
	amount, _ := strconv.ParseInt(quote.AmountMinor, 10, 64)
	if order, err := svc.Detail(ctx, user, org, orderID); err != nil || order.PaymentPending {
		t.Fatalf("unexpired checkout should still be resumable: %+v %v", order, err)
	}
	exec("UPDATE payment_attempts SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 HOUR")
	if order, err := svc.Detail(ctx, user, org, orderID); err != nil || !order.PaymentPending {
		t.Fatalf("unresolved provider attempt: %+v %v", order, err)
	}
	for _, key := range []string{"stripe-checkout", "replacement"} {
		if _, err = svc.StartHostedCheckout(ctx, user, org, orderID, channelID, key, false); !errors.Is(err, ErrPaymentPending) || sessionRequests.Load() != 1 {
			t.Fatalf("second hosted checkout for unresolved attempt: %v", err)
		}
	}
	payload := stripeWebhookPayload("evt_db_paid_1", attempt.ID, orderID, amount)
	now := time.Now()
	if _, err = svc.HandlePaymentWebhook(ctx, channelID, payload, signStripePayload(t, []byte("wrong"), payload, now)); !errors.Is(err, ErrDenied) {
		t.Fatalf("unsigned webhook = %v", err)
	}
	wrongAmount := stripeWebhookPayload("evt_db_wrong", attempt.ID, orderID, amount+1)
	if _, err = svc.HandlePaymentWebhook(ctx, channelID, wrongAmount, signStripePayload(t, webhookSecret, wrongAmount, now)); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong amount webhook = %v", err)
	}
	intent := stripePaymentIntent{ID: "pi_test_1", Amount: amount, Currency: "cny",
		Metadata: map[string]string{"order_id": orderID, "attempt_id": attempt.ID}}
	failure := func(intent stripePaymentIntent, eventID, kind, status string) error {
		t.Helper()
		raw := stripeFailureBody(t, eventID, kind, status, intent)
		id, err := svc.HandlePaymentWebhook(ctx, channelID, raw, signStripePayload(t, webhookSecret, raw, now))
		if id != "" {
			t.Fatal("failure returned a payment ID")
		}
		return err
	}
	if err := failure(intent, "evt_bad_status", "canceled", "processing"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("inconsistent cancellation: %v", err)
	}
	wrong := intent
	wrong.Amount++
	if err := failure(wrong, "evt_wrong_amount", "canceled", "canceled"); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong cancellation amount: %v", err)
	}
	for range 2 {
		if err := failure(intent, "evt_try", "payment_failed", "requires_payment_method"); err != nil {
			t.Fatalf("retryable failure: %v", err)
		}
	}
	wrong = intent
	wrong.ID = "pi_unrelated"
	if err := failure(wrong, "evt_wrong_intent", "canceled", "canceled"); !errors.Is(err, ErrConflict) {
		t.Fatalf("unrelated cancellation: %v", err)
	}
	if err := failure(intent, "evt_try", "canceled", "canceled"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed event type on replay: %v", err)
	}
	paymentID, err := svc.HandlePaymentWebhook(ctx, channelID, payload, signStripePayload(t, webhookSecret, payload, now))
	if err != nil || !validID(paymentID) {
		t.Fatalf("book payment = %q, %v", paymentID, err)
	}
	if err := failure(intent, "evt_late_failure", "payment_failed", "requires_payment_method"); err != nil {
		t.Fatalf("late failure: %v", err)
	}
	if order, err := svc.Detail(ctx, user, org, orderID); err != nil || order.PaymentPending || order.State != "paid" {
		t.Fatalf("settled provider attempt: %+v %v", order, err)
	}
	replayed, err := svc.HandlePaymentWebhook(ctx, channelID, payload, signStripePayload(t, webhookSecret, payload, now))
	if err != nil || replayed != paymentID {
		t.Fatalf("replayed payment = %q, want %q, %v", replayed, paymentID, err)
	}
	var count int
	if err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payments WHERE merchant_id=UNHEX(?)", channelID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("provider payments = %d, %v", count, err)
	}
	if err = db.QueryRowContext(ctx, `SELECT amount_minor FROM postings p JOIN ledger_accounts a ON a.id=p.account_id
 WHERE a.account_key='stripe_clearing'`).Scan(&amount); err != nil || amount != 2900 {
		t.Fatalf("stripe clearing posting = %d, %v", amount, err)
	}
	if found, err := svc.FulfillNext(ctx); err != nil || !found {
		t.Fatalf("fulfillment = %t, %v", found, err)
	}
	var state string
	if err = db.QueryRowContext(ctx, "SELECT state FROM orders WHERE id=UNHEX(?)", orderID).Scan(&state); err != nil || state != "completed" {
		t.Fatalf("order state = %q, %v", state, err)
	}
	refund, err := svc.RequestRefund(ctx, user, org, orderID, "stripe-refund-one", amount, "customer request")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ReviewRefund(ctx, staff, "stripe-review", refund.ID, "approve", "approved refund"); err != nil {
		t.Fatal(err)
	}
	refund, err = svc.SubmitRefund(ctx, staff, refund.ID, "stripe-submit")
	if err != nil || refund.State != "review" || refund.ChannelRef != "re_test_1" {
		t.Fatalf("refund pending: %+v %v", refund, err)
	}
	if _, err = svc.RequestRefund(ctx, user, org, orderID, "excess-refund", 1, "already reserved"); !errors.Is(err, ErrConflict) {
		t.Fatalf("pending refund reservation: %v", err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE refunds SET submitted_at=UTC_TIMESTAMP(6)-INTERVAL 2 DAY"); err != nil {
		t.Fatal(err)
	}
	refund, err = svc.SubmitRefund(ctx, staff, refund.ID, "stripe-submit")
	if err != nil || refund.State != "settled" || refund.ChannelRef != "re_test_1" || refundRequests.Load() != 1 || refundLookups.Load() != 1 {
		t.Fatalf("settled stripe refund = %+v, %v, requests=%d", refund, err, refundRequests.Load())
	}
	if replay, err := svc.SubmitRefund(ctx, staff, refund.ID, "stripe-submit"); err != nil || replay.State != "settled" || refundLookups.Load() != 1 || refundRequests.Load() != 1 {
		t.Fatalf("refund replay: %+v %v", replay, err)
	}
	if err = db.QueryRowContext(ctx, "SELECT state FROM payments WHERE id=UNHEX(?)", paymentID).Scan(&state); err != nil || state != "refunded" {
		t.Fatalf("payment state after refund = %q, %v", state, err)
	}
	if id, err := svc.HandlePaymentWebhook(ctx, channelID, payload, signStripePayload(t, webhookSecret, payload, now)); err != nil || id != paymentID {
		t.Fatalf("verified replay after refund: %s %v", id, err)
	}
}

func TestStripeAutoRenewalChargesOffSessionOnce(t *testing.T) {
	for _, scenario := range []string{"immediate", "config-recovered", "processing", "declined", "revoked", "lost-response", "short-capture",
		"cancel-in-flight", "cancel-processing", "cancel-lost-response", "webhook-before-decline", "webhook-canceled"} {
		t.Run(scenario, func(t *testing.T) { runAutoRenewal(t, scenario) })
	}
}

func runAutoRenewal(t *testing.T, scenario string) {
	var customers, intents, lookups atomic.Int32
	var captured atomic.Pointer[stripePaymentIntent]
	cancelInFlight := strings.HasPrefix(scenario, "cancel-")
	pause := cancelInFlight || scenario == "webhook-before-decline"
	dispatched, resume := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/customers":
			customers.Add(1)
			_ = r.ParseForm()
			if r.Form.Get("payment_method") != "pm_renew_test" ||
				r.Header.Get("Idempotency-Key") == "" {
				http.Error(w, "bad customer", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"id":"cus_renew_test"}`)
		case "/v1/payment_intents":
			intents.Add(1)
			_ = r.ParseForm()
			if r.Form.Get("off_session") != "true" || r.Form.Get("confirm") != "true" ||
				r.Form.Get("customer") != "cus_renew_test" || r.Form.Get("payment_method") != "pm_renew_test" ||
				!strings.HasPrefix(r.Header.Get("Idempotency-Key"), "edge-renew-") {
				http.Error(w, "bad intent", http.StatusBadRequest)
				return
			}
			amount, _ := strconv.ParseInt(r.Form.Get("amount"), 10, 64)
			intent := stripePaymentIntent{ID: "pi_renew_test", Status: "succeeded", Amount: amount, AmountReceived: amount, Currency: "cny", Customer: "cus_renew_test",
				Metadata: map[string]string{"attempt_id": r.Form.Get("metadata[attempt_id]"), "order_id": r.Form.Get("metadata[order_id]")}}
			if scenario == "short-capture" {
				intent.AmountReceived--
			}
			if old := captured.Load(); old != nil && old.Metadata["attempt_id"] != intent.Metadata["attempt_id"] {
				t.Error("retry changed the provider idempotency key")
			}
			captured.Store(&intent)
			if pause && intents.Load() == 1 {
				close(dispatched)
				select {
				case <-resume:
				case <-r.Context().Done():
					return
				case <-time.After(10 * time.Second):
					t.Error("renewal dispatch held locks during provider request")
					return
				}
			}
			if (scenario == "lost-response" || scenario == "cancel-lost-response") && intents.Load() == 1 {
				http.Error(w, "unavailable", http.StatusBadGateway)
				return
			}
			result := intent
			if scenario == "processing" || scenario == "cancel-processing" || scenario == "webhook-canceled" {
				result.Status = "processing"
				result.AmountReceived = 0
			}
			if scenario == "declined" || scenario == "webhook-before-decline" {
				result.Status = "requires_payment_method"
				result.AmountReceived = 0
				w.WriteHeader(http.StatusPaymentRequired)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"payment_intent": result}})
				return
			}
			_ = json.NewEncoder(w).Encode(result)
		case "/v1/payment_intents/pi_renew_test":
			if r.Method != http.MethodGet || r.Header.Get("Idempotency-Key") != "" {
				t.Error("expected an authenticated retrieval")
			}
			lookups.Add(1)
			_ = json.NewEncoder(w).Encode(captured.Load())
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	configPath, webhook := writeStripeConfig(t, server.URL)
	db := isolatedDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	svc := New(db)
	if err := svc.SeedCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	plans, err := svc.CatalogPage(ctx, "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	org, project, user, staff := newID(), newID(), newID(), newID()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'renewal')", org)
	exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'default')", project, org)
	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)", user, user+"@example.test")
	exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')", org, user)
	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", staff, staff+"@example.test")
	exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff','finance',UNHEX(REPEAT('00',16)))`, newID(), staff)
	quote, err := svc.Quote(ctx, user, org, newID(), QuoteInput{Currency: "CNY", ProjectID: project,
		Items: []QuoteItem{{PriceID: plans[0].Prices[0].ID, Quantity: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	orderID, err := svc.Place(ctx, user, org, newID(), quote.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.SeedSandbox(ctx); err != nil {
		t.Fatal(err)
	}
	methods, err := svc.PaymentMethods(ctx, user, org)
	if err != nil {
		t.Fatal(err)
	}
	var sandboxID string
	for _, method := range methods {
		if method.Provider == "sandbox" {
			sandboxID = method.ID
		}
	}
	if _, err = svc.CheckoutSandbox(ctx, user, org, orderID, sandboxID, "initial-payment"); err != nil {
		t.Fatal(err)
	}
	if found, err := svc.FulfillNext(ctx); err != nil || !found {
		t.Fatalf("initial fulfillment = %t, %v", found, err)
	}
	channel, err := svc.CreatePaymentChannel(ctx, staff, "renewal-channel", "stripe", "renewal",
		"file:"+configPath)
	if err != nil {
		t.Fatal(err)
	}
	var contractID, priceID string
	var secondsBefore int64
	if err = db.QueryRowContext(ctx, `SELECT LOWER(HEX(c.id)),LOWER(HEX(pr.id)),
 TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),c.valid_until)
 FROM contracts c JOIN order_items i ON i.id=c.original_item JOIN prices pr ON pr.plan_version=c.plan_version
 WHERE i.order_id=UNHEX(?) AND pr.period_key='month' LIMIT 1`, orderID).Scan(&contractID, &priceID, &secondsBefore); err != nil {
		t.Fatal(err)
	}
	amount, _ := strconv.ParseInt(quote.AmountMinor, 10, 64)
	if _, err := svc.ConfigureRenewalMandate(ctx, user, org, contractID, "invalid-reference",
		channel.ID, "unrelated-input", priceID, amount); !errors.Is(err, ErrInvalid) || customers.Load() != 0 {
		t.Fatalf("invalid method reference reached provider: %v", err)
	}
	mandate, err := svc.ConfigureRenewalMandate(ctx, user, org, contractID, "renewal-mandate",
		channel.ID, "pm_renew_test", priceID, amount)
	if err != nil || !mandate.AutoRenew || customers.Load() != 1 {
		t.Fatalf("mandate = %+v, %v, customers=%d", mandate, err, customers.Load())
	}
	exec("UPDATE renewal_mandates SET next_due_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE id=UNHEX(?)", mandate.ID)
	var item dueRenewal
	item.id, item.contractID = mandate.ID, contractID
	if err = db.QueryRowContext(ctx, `SELECT DATE_FORMAT(next_due_at,'%Y-%m-%d %H:%i:%s.%f'),payment_ref FROM renewal_mandates`).Scan(&item.due, &item.raw); err != nil {
		t.Fatal(err)
	}
	if scenario == "revoked" {
		if _, err = svc.SetAutoRenew(ctx, user, org, contractID, false, "", newID()); err != nil {
			t.Fatal(err)
		}
		if err = svc.renewMandate(ctx, item); !errors.Is(err, ErrConflict) || intents.Load() != 0 {
			t.Fatalf("stale queued mandate: %v, requests=%d", err, intents.Load())
		}
		return
	}
	if scenario == "config-recovered" {
		if err := os.Rename(configPath, configPath+".offline"); err != nil {
			t.Fatal(err)
		}
		if err := svc.renewMandate(ctx, item); err == nil || intents.Load() != 0 {
			t.Fatalf("missing config produced %d requests: %v", intents.Load(), err)
		}
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM payment_attempts WHERE state='created' AND dispatch_started_at IS NULL").Scan(&n); err != nil || n != 1 {
			t.Fatalf("unsent attempts %d: %v", n, err)
		}
		exec("UPDATE payment_attempts SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 DAY")
		if err := os.Rename(configPath+".offline", configPath); err != nil {
			t.Fatal(err)
		}
	}
	wantRequests := int32(1)
	type result struct {
		n   int
		err error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() { n, err := New(db).ProcessRenewals(ctx, 1); results <- result{n, err} }()
	}
	bookCallback := func() {
		t.Helper()
		intent := captured.Load()
		if _, err := svc.bookProviderPayment(ctx, PaymentEvent{MethodID: channel.ID, AttemptID: intent.Metadata["attempt_id"],
			OrderID: intent.Metadata["order_id"], EventID: "evt_renew_callback", TransactionID: intent.ID,
			AmountMinor: quote.AmountMinor, Currency: "CNY"}, "stripe"); err != nil {
			t.Fatal(err)
		}
		if found, err := svc.FulfillNext(ctx); err != nil || !found {
			t.Fatalf("callback fulfillment = %v %v", found, err)
		}
	}
	if pause {
		func() {
			defer close(resume)
			select {
			case <-dispatched:
			case <-time.After(10 * time.Second):
				t.Fatal("missing provider request")
			}
			var recorded bool
			if err := db.QueryRowContext(ctx, `SELECT dispatch_started_at IS NOT NULL FROM payment_attempts
 WHERE id=UNHEX(?)`, captured.Load().Metadata["attempt_id"]).Scan(&recorded); err != nil || !recorded {
				t.Fatalf("dispatch was not committed: %v", err)
			}
			if cancelInFlight {
				if _, err := svc.SetAutoRenew(ctx, user, org, contractID, false, "", newID()); err != nil {
					t.Fatal(err)
				}
			} else {
				bookCallback()
			}
		}()
	}
	first, second := <-results, <-results
	processed, err := first.n+second.n, errors.Join(first.err, second.err)
	if scenario == "cancel-lost-response" {
		if err == nil || processed != 0 {
			t.Fatal("expected an unknown outcome")
		}
		exec("UPDATE renewal_mandates SET retry_at=NULL")
		if n, err := svc.ProcessRenewals(ctx, 1); err != nil || n != 0 || intents.Load() != 1 || lookups.Load() != 0 {
			t.Fatalf("revoked charge retried: %d %v POST=%d GET=%d", n, err, intents.Load(), lookups.Load())
		}
		bookCallback()
	}
	if scenario == "short-capture" {
		if !errors.Is(err, ErrConflict) || processed != 0 || intents.Load() != 1 {
			t.Fatalf("partial collection: %d %v, POST=%d", processed, err, intents.Load())
		}
		exec("UPDATE renewal_mandates SET retry_at=NULL")
		processed, err = svc.ProcessRenewals(ctx, 1)
		if !errors.Is(err, ErrConflict) || processed != 0 || intents.Load() != 1 || lookups.Load() != 1 {
			t.Fatalf("partial collection retry: %d %v, POST=%d, GET=%d", processed, err, intents.Load(), lookups.Load())
		}
		var unresolved int
		if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM orders o JOIN payment_attempts a ON a.order_id=o.id
 WHERE o.renewal_mandate_id=UNHEX(?) AND o.state='pending' AND a.state='pending' AND a.provider_ref='pi_renew_test'
 AND NOT EXISTS (SELECT 1 FROM payments p WHERE p.order_id=o.id)`, mandate.ID).Scan(&unresolved); err != nil || unresolved != 1 {
			t.Fatalf("partial collection must stay unbooked: count=%d, %v", unresolved, err)
		}
		return
	}
	if scenario == "lost-response" {
		if err == nil || processed != 0 || intents.Load() != 1 {
			t.Fatalf("missing response: processed=%d, %v, requests=%d", processed, err, intents.Load())
		}
		exec("UPDATE renewal_mandates SET retry_at=NULL")
		processed, err = svc.ProcessRenewals(ctx, 1)
		wantRequests = 2
	}
	if scenario != "cancel-lost-response" && (err != nil || processed != 1 || intents.Load() != wantRequests) {
		t.Fatalf("renewal processing = %d, %v, intents=%d", processed, err, intents.Load())
	}
	if scenario == "webhook-canceled" {
		raw := stripeFailureBody(t, "evt_canceled", "canceled", "canceled", *captured.Load())
		for range 2 {
			if id, err := svc.HandlePaymentWebhook(ctx, channel.ID, raw, signStripePayload(t, webhook, raw, time.Now())); err != nil || id != "" {
				t.Fatalf("cancel renewal: %q %v", id, err)
			}
		}
		exec("UPDATE renewal_mandates SET retry_at=NULL")
		if n, err := svc.ProcessRenewals(ctx, 1); err != nil || n != 0 || intents.Load() != 1 {
			t.Fatalf("retried canceled payment: %d %v", n, err)
		}
	}
	if scenario == "declined" || scenario == "webhook-canceled" {
		var cancelled int
		if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM orders o JOIN renewal_mandates rm ON rm.id=o.renewal_mandate_id
 WHERE o.state='cancelled' AND rm.revoked_at IS NOT NULL`).Scan(&cancelled); err != nil || cancelled != 1 {
			t.Fatalf("declined order: %v, count=%d", err, cancelled)
		}
		return
	}
	if scenario == "processing" || scenario == "cancel-processing" {
		var autoID string
		if err = db.QueryRowContext(ctx, `SELECT LOWER(HEX(o.id)) FROM orders o JOIN renewal_mandates rm ON rm.id=o.renewal_mandate_id
 WHERE o.state='pending' AND rm.next_due_at=o.renewal_due_at AND rm.retry_at>UTC_TIMESTAMP(6)`).Scan(&autoID); err != nil {
			t.Fatal(err)
		}
		if order, err := svc.Detail(ctx, user, org, autoID); err != nil || !order.PaymentPending {
			t.Fatalf("automatic renewal must not invite manual checkout: %+v %v", order, err)
		}
		if _, err := svc.StartCheckout(ctx, user, org, autoID, channel.ID, newID()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("hosted checkout on an automatic order: %v", err)
		}
		if _, err := svc.bookProviderPayment(ctx, PaymentEvent{MethodID: channel.ID, AttemptID: captured.Load().Metadata["attempt_id"], OrderID: autoID,
			EventID: "evt_wrong_intent", TransactionID: "pi_other", AmountMinor: quote.AmountMinor, Currency: "CNY"}, "stripe"); !errors.Is(err, ErrConflict) {
			t.Fatalf("receipt for another intent: %v", err)
		}
		exec("UPDATE renewal_mandates SET retry_at=NULL")
		exec("UPDATE quotes SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 2 DAY")
		exec("UPDATE payment_attempts SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 2 DAY")
		exec("DELETE FROM memberships WHERE user_id=UNHEX(?)", user)
		processed, err = svc.ProcessRenewals(ctx, 1)
		if err != nil || processed != 1 || intents.Load() != 1 || lookups.Load() != 1 {
			t.Fatalf("processing retry: %d %v, POST=%d, GET=%d", processed, err, intents.Load(), lookups.Load())
		}
	}
	var secondsAfter int64
	if pause {
		var settled int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM renewal_mandates rm JOIN orders o ON o.renewal_mandate_id=rm.id
 JOIN payment_attempts a ON a.order_id=o.id WHERE rm.id=UNHEX(?) AND (rm.revoked_at IS NOT NULL)=?
 AND o.state='completed' AND a.state='succeeded' AND a.provider_ref='pi_renew_test'`, mandate.ID, cancelInFlight).
			Scan(&settled); err != nil || settled != 1 {
			t.Fatalf("in-flight outcome: %d %v", settled, err)
		}
	}
	if err = db.QueryRowContext(ctx, `SELECT TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),valid_until) FROM contracts WHERE id=UNHEX(?)`, contractID).
		Scan(&secondsAfter); err != nil || secondsAfter < secondsBefore+27*86400 {
		t.Fatalf("renewal expiry before=%d after=%d err=%v", secondsBefore, secondsAfter, err)
	}
	processed, err = svc.ProcessRenewals(ctx, 1)
	if err != nil || processed != 0 || intents.Load() != wantRequests {
		t.Fatalf("duplicate renewal processing = %d, %v, intents=%d", processed, err, intents.Load())
	}
	var paymentCount int
	if err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM payments WHERE order_id<>UNHEX(?)", orderID).Scan(&paymentCount); err != nil || paymentCount != 1 {
		t.Fatalf("renewal payment count = %d, %v", paymentCount, err)
	}
}

func TestStripeDoesNotFollowCredentialedRedirects(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	path, _ := writeStripeConfig(t, server.URL)
	provider, err := loadStripeProvider("file:" + path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = provider.createCheckout(t.Context(), Attempt{AmountMinor: "2900", Currency: "CNY"})
	if !errors.Is(err, ErrConflict) || calls.Load() != 1 {
		t.Fatalf("unexpected redirect handling: %v, requests=%d", err, calls.Load())
	}
	path, _ = writeStripeConfig(t, "https://payments.example")
	if _, err = loadStripeProvider("file:" + path); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted unencrypted checkout return URL with HTTPS provider: %v", err)
	}
}
