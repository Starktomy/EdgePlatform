package commerce

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/privatefile"
)

const (
	paymentWebhookTolerance = 5 * time.Minute
	maxPaymentHTTPBody      = 256 << 10
)

type stripeConfig struct {
	SecretKeyFile     string `json:"secret_key_file"`
	WebhookSecretFile string `json:"webhook_secret_file"`
	APIBase           string `json:"api_base,omitempty"`
	SuccessURL        string `json:"success_url"`
	CancelURL         string `json:"cancel_url"`
}

type stripeProvider struct {
	baseURL       *url.URL
	secretKey     []byte
	webhookSecret []byte
	successURL    string
	cancelURL     string
	client        *http.Client
	now           func() time.Time
}

type stripeCheckoutSession struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

type stripeRefund struct {
	Metadata      map[string]string `json:"metadata"`
	PaymentIntent string            `json:"payment_intent"`
	Amount        int64             `json:"amount"`
	Currency      string            `json:"currency"`
	ID            string            `json:"id"`
	Status        string            `json:"status"`
}

type stripePaymentIntent struct {
	ID             string            `json:"id"`
	Status         string            `json:"status"`
	Amount         int64             `json:"amount"`
	AmountReceived int64             `json:"amount_received"`
	Currency       string            `json:"currency"`
	Customer       string            `json:"customer"`
	Metadata       map[string]string `json:"metadata"`
}

func (intent stripePaymentIntent) collectedInFull() bool {
	return intent.Status == "succeeded" && intent.Amount > 0 && intent.AmountReceived == intent.Amount
}

type stripeCustomer struct {
	ID string `json:"id"`
}

func loadStripeProvider(signingRef string) (*stripeProvider, error) {
	if !strings.HasPrefix(signingRef, "file:/") {
		return nil, ErrInvalid
	}
	raw, err := privatefile.Read(strings.TrimPrefix(signingRef, "file:"))
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(raw)
	var config stripeConfig
	if len(raw) > 65536 || json.Unmarshal(raw, &config) != nil {
		return nil, ErrInvalid
	}
	config.APIBase = strings.TrimSpace(config.APIBase)
	if config.APIBase == "" {
		config.APIBase = "https://api.stripe.com"
	}
	base, err := url.Parse(config.APIBase)
	if err != nil || base.User != nil || base.RawQuery != "" || base.Fragment != "" || !allowedPaymentURL(base) {
		return nil, ErrInvalid
	}
	for _, rawURL := range []string{config.SuccessURL, config.CancelURL} {
		parsed, parseErr := url.Parse(rawURL)
		if parseErr != nil || !allowedPaymentURL(parsed) || (base.Scheme == "https" && parsed.Scheme != "https") {
			return nil, ErrInvalid
		}
	}
	secret, err := readSecretLine(config.SecretKeyFile, 512)
	if err != nil {
		return nil, err
	}
	webhook, err := readSecretLine(config.WebhookSecretFile, 512)
	if err != nil {
		clear(secret)
		return nil, err
	}
	return &stripeProvider{baseURL: base, secretKey: secret, webhookSecret: webhook,
		successURL: config.SuccessURL, cancelURL: config.CancelURL,
		client: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}, now: time.Now}, nil
}

func readSecretLine(path string, limit int) ([]byte, error) {
	raw, err := privatefile.Read(path)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(raw)
	value := bytes.TrimSpace(raw)
	if len(value) == 0 || len(value) > limit || bytes.ContainsAny(value, "\r\n\x00") {
		return nil, ErrInvalid
	}
	return bytes.Clone(value), nil
}

func allowedPaymentURL(value *url.URL) bool {
	if value == nil || value.Hostname() == "" || value.User != nil {
		return false
	}
	if value.Scheme == "https" {
		return true
	}
	if value.Scheme != "http" {
		return false
	}
	host := value.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (p *stripeProvider) createCheckout(ctx context.Context, attempt Attempt) (stripeCheckoutSession, error) {
	form := url.Values{}
	form.Set("mode", "payment")
	form.Set("success_url", p.successURL)
	form.Set("cancel_url", p.cancelURL)
	form.Set("client_reference_id", attempt.ID)
	form.Set("metadata[attempt_id]", attempt.ID)
	form.Set("metadata[order_id]", attempt.OrderID)
	// Checkout session metadata is separate from the intent sent in webhooks.
	form.Set("payment_intent_data[metadata][attempt_id]", attempt.ID)
	form.Set("payment_intent_data[metadata][order_id]", attempt.OrderID)
	form.Set("line_items[0][quantity]", "1")
	form.Set("line_items[0][price_data][currency]", strings.ToLower(attempt.Currency))
	form.Set("line_items[0][price_data][unit_amount]", attempt.AmountMinor)
	form.Set("line_items[0][price_data][product_data][name]", "EdgePlatform order "+attempt.OrderID)
	endpoint := p.baseURL.ResolveReference(&url.URL{Path: "/v1/checkout/sessions"})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return stripeCheckoutSession{}, err
	}
	request.Header.Set("Authorization", "Bearer "+string(p.secretKey))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Idempotency-Key", "edge-attempt-"+attempt.ID)
	response, err := p.client.Do(request)
	if err != nil {
		return stripeCheckoutSession{}, ErrConflict
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxPaymentHTTPBody+1))
	if err != nil || len(raw) > maxPaymentHTTPBody || response.StatusCode != http.StatusOK {
		return stripeCheckoutSession{}, ErrConflict
	}
	var session stripeCheckoutSession
	if json.Unmarshal(raw, &session) != nil || session.ID == "" || session.URL == "" {
		return stripeCheckoutSession{}, ErrConflict
	}
	parsed, err := url.Parse(session.URL)
	if err != nil || !allowedPaymentURL(parsed) || (p.baseURL.Scheme == "https" && parsed.Scheme != "https") {
		return stripeCheckoutSession{}, ErrConflict
	}
	return session, nil
}

func stripeResourceID(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) || len(value) <= len(prefix) || len(value) > 128 {
		return false
	}
	for _, ch := range value[len(prefix):] {
		if ch != '_' && (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') {
			return false
		}
	}
	return true
}

// A lost POST response can be reconciled even after its replay window.
// Limit the work per request, and fail closed on incomplete or ambiguous pages.
func (p *stripeProvider) lookupRefund(ctx context.Context, intent, refundID string) (string, error) {
	if !stripeResourceID(intent, "pi_") || !validID(refundID) {
		return "", ErrInvalid
	}
	urlParams := url.Values{"payment_intent": {intent}, "limit": {"100"}}
	var found string
	for range 10 {
		endpoint := p.baseURL.ResolveReference(&url.URL{Path: "/v1/refunds", RawQuery: urlParams.Encode()})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+string(p.secretKey))
		resp, err := p.client.Do(req)
		if err != nil {
			return "", ErrConflict
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPaymentHTTPBody+1))
		resp.Body.Close()
		var page struct {
			Data    []stripeRefund `json:"data"`
			HasMore *bool          `json:"has_more"`
		}
		if err != nil || len(raw) > maxPaymentHTTPBody || resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &page) != nil ||
			page.Data == nil || page.HasMore == nil {
			return "", ErrConflict
		}
		for _, v := range page.Data {
			if !stripeResourceID(v.ID, "re_") || v.PaymentIntent != intent {
				return "", ErrConflict
			}
			if v.Metadata["refund_id"] == refundID {
				if found != "" {
					return "", ErrConflict
				}
				found = v.ID
			}
		}
		if !*page.HasMore {
			return found, nil
		}
		if len(page.Data) == 0 {
			return "", ErrConflict
		}
		urlParams.Set("starting_after", page.Data[len(page.Data)-1].ID)
	}
	return "", ErrConflict
}

func (p *stripeProvider) resolveRefund(ctx context.Context, paymentIntent string, amount int64, refundID, existing string) (stripeRefund, error) {
	if !validExternalRef(paymentIntent) || amount <= 0 || !validID(refundID) {
		return stripeRefund{}, ErrInvalid
	}
	path := "/v1/refunds"
	method := http.MethodPost
	var body io.Reader
	if existing != "" {
		if !stripeResourceID(existing, "re_") {
			return stripeRefund{}, ErrConflict
		}
		method = http.MethodGet
		path += "/" + existing
	} else {
		form := url.Values{}
		form.Set("payment_intent", paymentIntent)
		form.Set("amount", strconv.FormatInt(amount, 10))
		form.Set("metadata[refund_id]", refundID)
		body = strings.NewReader(form.Encode())
	}
	endpoint := p.baseURL.ResolveReference(&url.URL{Path: path})
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return stripeRefund{}, err
	}
	request.Header.Set("Authorization", "Bearer "+string(p.secretKey))
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Idempotency-Key", "edge-refund-"+refundID)
	}
	response, err := p.client.Do(request)
	if err != nil {
		return stripeRefund{}, ErrConflict
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxPaymentHTTPBody+1))
	if err != nil || len(raw) > maxPaymentHTTPBody || response.StatusCode != http.StatusOK {
		return stripeRefund{}, ErrConflict
	}
	var refund stripeRefund
	if json.Unmarshal(raw, &refund) != nil || !stripeResourceID(refund.ID, "re_") ||
		existing != "" && refund.ID != existing || refund.PaymentIntent != paymentIntent || refund.Amount != amount ||
		!strings.EqualFold(refund.Currency, "CNY") {
		return stripeRefund{}, ErrConflict
	}
	switch refund.Status {
	case "succeeded", "pending", "failed", "canceled", "requires_action":
	default:
		return stripeRefund{}, ErrConflict
	}
	return refund, nil
}

func (p *stripeProvider) createRecurringCustomer(ctx context.Context, paymentMethod, orgID, contractID string) (string, error) {
	if !validExternalRef(paymentMethod) || !validID(orgID) || !validID(contractID) {
		return "", ErrInvalid
	}
	form := url.Values{}
	form.Set("payment_method", paymentMethod)
	form.Set("invoice_settings[default_payment_method]", paymentMethod)
	form.Set("metadata[org_id]", orgID)
	form.Set("metadata[contract_id]", contractID)
	endpoint := p.baseURL.ResolveReference(&url.URL{Path: "/v1/customers"})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+string(p.secretKey))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	accountDigest := sha256.Sum256([]byte(paymentMethod))
	request.Header.Set("Idempotency-Key", "edge-customer-"+contractID+"-"+fmt.Sprintf("%x", accountDigest[:8]))
	response, err := p.client.Do(request)
	if err != nil {
		return "", ErrConflict
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxPaymentHTTPBody+1))
	if err != nil || len(raw) > maxPaymentHTTPBody || response.StatusCode != http.StatusOK {
		return "", ErrConflict
	}
	var customer stripeCustomer
	if json.Unmarshal(raw, &customer) != nil || !validExternalRef(customer.ID) {
		return "", ErrConflict
	}
	return customer.ID, nil
}

func (p *stripeProvider) resolveOffSession(ctx context.Context, customer, paymentMethod, amountMinor, currency, attemptID, orderID, existing string) (stripePaymentIntent, error) {
	amount, err := paymentAmount(amountMinor)
	if err != nil || !validExternalRef(customer) || !validExternalRef(paymentMethod) || !validID(attemptID) ||
		!validID(orderID) || currency != "CNY" {
		return stripePaymentIntent{}, ErrInvalid
	}
	var request *http.Request
	if existing == "" {
		form := url.Values{}
		form.Set("amount", strconv.FormatInt(amount, 10))
		form.Set("currency", strings.ToLower(currency))
		form.Set("customer", customer)
		form.Set("payment_method", paymentMethod)
		form.Set("off_session", "true")
		form.Set("confirm", "true")
		form.Set("metadata[attempt_id]", attemptID)
		form.Set("metadata[order_id]", orderID)

		endpoint := p.baseURL.ResolveReference(&url.URL{Path: "/v1/payment_intents"})
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(form.Encode()))
	} else {
		if !stripeResourceID(existing, "pi_") {
			return stripePaymentIntent{}, ErrInvalid
		}
		endpoint := p.baseURL.ResolveReference(&url.URL{Path: "/v1/payment_intents/" + existing})
		request, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	}
	if err != nil {
		return stripePaymentIntent{}, err
	}
	request.Header.Set("Authorization", "Bearer "+string(p.secretKey))
	if existing == "" {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Idempotency-Key", "edge-renew-"+attemptID)
	}
	response, err := p.client.Do(request)
	if err != nil {
		return stripePaymentIntent{}, ErrConflict
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxPaymentHTTPBody+1))
	if err != nil || len(raw) > maxPaymentHTTPBody {
		return stripePaymentIntent{}, ErrConflict
	}
	var intent stripePaymentIntent
	switch response.StatusCode {
	case http.StatusOK:
		if json.Unmarshal(raw, &intent) != nil {
			return stripePaymentIntent{}, ErrConflict
		}
	case http.StatusPaymentRequired:
		var failure struct {
			Error struct {
				Intent stripePaymentIntent `json:"payment_intent"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &failure) != nil {
			return stripePaymentIntent{}, ErrConflict
		}
		intent = failure.Error.Intent
		if intent.Status != "requires_payment_method" && intent.Status != "requires_action" {
			return stripePaymentIntent{}, ErrConflict
		}
	default:
		return stripePaymentIntent{}, ErrConflict
	}
	if !stripeResourceID(intent.ID, "pi_") || existing != "" && existing != intent.ID ||
		intent.Customer != customer || intent.Amount != amount || intent.Currency != strings.ToLower(currency) ||
		intent.Metadata["attempt_id"] != attemptID || intent.Metadata["order_id"] != orderID || intent.Status == "" {
		return stripePaymentIntent{}, ErrConflict
	}
	return intent, nil
}

func (p *stripeProvider) verifyWebhook(payload []byte, signature string) (PaymentEvent, error) {
	var timestamp int64
	var signatures [][]byte
	for _, item := range strings.Split(signature, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok {
			continue
		}
		switch key {
		case "t":
			parsed, err := strconv.ParseInt(value, 10, 64)
			if err != nil || parsed <= 0 {
				return PaymentEvent{}, ErrDenied
			}
			timestamp = parsed
		case "v1":
			decoded, err := hex.DecodeString(value)
			if err == nil && len(decoded) == sha256.Size {
				signatures = append(signatures, decoded)
			}
		}
	}
	if timestamp == 0 || len(signatures) == 0 {
		return PaymentEvent{}, ErrDenied
	}
	signedAt := time.Unix(timestamp, 0)
	if difference := p.now().Sub(signedAt); difference < -paymentWebhookTolerance || difference > paymentWebhookTolerance {
		return PaymentEvent{}, ErrDenied
	}
	mac := hmac.New(sha256.New, p.webhookSecret)
	_, _ = fmt.Fprintf(mac, "%d.", timestamp)
	mac.Write(payload)
	expected := mac.Sum(nil)
	valid := false
	for _, candidate := range signatures {
		valid = hmac.Equal(expected, candidate) || valid
	}
	if !valid {
		return PaymentEvent{}, ErrDenied
	}
	var event struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object json.RawMessage `json:"object"`
		} `json:"data"`
	}
	if json.Unmarshal(payload, &event) != nil || event.ID == "" || len(event.Data.Object) == 0 {
		return PaymentEvent{}, ErrInvalid
	}
	switch event.Type {
	case "checkout.session.completed", "checkout.session.async_payment_succeeded":
		var object struct {
			ID                string            `json:"id"`
			ClientReferenceID string            `json:"client_reference_id"`
			PaymentIntent     string            `json:"payment_intent"`
			PaymentStatus     string            `json:"payment_status"`
			AmountTotal       int64             `json:"amount_total"`
			Currency          string            `json:"currency"`
			Metadata          map[string]string `json:"metadata"`
		}
		if json.Unmarshal(event.Data.Object, &object) != nil || object.PaymentStatus != "paid" ||
			object.AmountTotal <= 0 || object.Currency == "" || !stripeResourceID(object.PaymentIntent, "pi_") {
			return PaymentEvent{}, ErrInvalid
		}
		attemptID := object.ClientReferenceID
		if attemptID == "" {
			attemptID = object.Metadata["attempt_id"]
		}
		if !validID(attemptID) || !validID(object.Metadata["order_id"]) ||
			object.Metadata["attempt_id"] != "" && object.Metadata["attempt_id"] != attemptID {
			return PaymentEvent{}, ErrInvalid
		}
		return PaymentEvent{AttemptID: attemptID, OrderID: object.Metadata["order_id"], EventID: event.ID,
			TransactionID: object.PaymentIntent, AmountMinor: strconv.FormatInt(object.AmountTotal, 10),
			Currency: strings.ToUpper(object.Currency)}, nil
	case "payment_intent.succeeded":
		var object stripePaymentIntent
		if json.Unmarshal(event.Data.Object, &object) != nil || !object.collectedInFull() ||
			object.Currency == "" || !validID(object.Metadata["attempt_id"]) ||
			!validID(object.Metadata["order_id"]) || !stripeResourceID(object.ID, "pi_") {
			return PaymentEvent{}, ErrInvalid
		}
		return PaymentEvent{AttemptID: object.Metadata["attempt_id"], OrderID: object.Metadata["order_id"], EventID: event.ID,
			TransactionID: object.ID, AmountMinor: strconv.FormatInt(object.AmountReceived, 10),
			Currency: strings.ToUpper(object.Currency)}, nil
	case "payment_intent.payment_failed", "payment_intent.canceled":
		var object stripePaymentIntent
		if json.Unmarshal(event.Data.Object, &object) != nil || object.Amount <= 0 || object.AmountReceived != 0 ||
			(event.Type == "payment_intent.canceled" && object.Status != "canceled") ||
			(event.Type == "payment_intent.payment_failed" && object.Status != "requires_payment_method") ||
			object.Currency == "" || !validID(object.Metadata["attempt_id"]) ||
			!validID(object.Metadata["order_id"]) || !stripeResourceID(object.ID, "pi_") {
			return PaymentEvent{}, ErrInvalid
		}
		return PaymentEvent{AttemptID: object.Metadata["attempt_id"], OrderID: object.Metadata["order_id"], EventID: event.ID,
			TransactionID: object.ID, AmountMinor: strconv.FormatInt(object.Amount, 10),
			Currency: strings.ToUpper(object.Currency), Failure: event.Type}, nil
	default:
		return PaymentEvent{}, ErrInvalid
	}
}

func (s *Service) paymentProvider(ctx context.Context, userID, orgID, methodID string) (string, string, error) {
	tx, _, err := s.begin(ctx, userID, orgID, false, true)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	channel, err := loadPaymentChannel(ctx, tx, methodID)
	if err != nil {
		return "", "", err
	}
	return channel.method, channel.signingRef, nil
}

// StartHostedCheckout returns either a Stripe-hosted payment URL or a completed
// local sandbox attempt when explicitly allowed by a development listener.
func (s *Service) StartHostedCheckout(ctx context.Context, userID, orgID, orderID, methodID, key string, allowSandbox bool) (Attempt, error) {
	provider, signingRef, err := s.paymentProvider(ctx, userID, orgID, methodID)
	if err != nil {
		return Attempt{}, err
	}
	if provider == "sandbox" && !allowSandbox {
		return Attempt{}, ErrNotFound
	}
	var client *stripeProvider
	if provider == "stripe" {
		// Local failures cannot leave a pending, possibly charged attempt.
		client, err = loadStripeProvider(signingRef)
		if err != nil {
			return Attempt{}, err
		}
		defer clear(client.secretKey)
		defer clear(client.webhookSecret)
	}
	attempt, err := s.startCheckout(ctx, userID, orgID, orderID, methodID, key, signingRef)
	if err != nil {
		return Attempt{}, err
	}
	if attempt.State == "succeeded" {
		return attempt, nil
	}
	switch provider {
	case "sandbox":
		return s.CheckoutSandboxAttempt(ctx, attempt)
	case "stripe":
		session, err := client.createCheckout(ctx, attempt)
		if err != nil {
			return Attempt{}, err
		}
		attempt.CheckoutURL = session.URL
		return attempt, nil
	default:
		return Attempt{}, ErrNotFound
	}
}

func (s *Service) HandlePaymentWebhook(ctx context.Context, channelID string, payload []byte, signature string) (string, error) {
	if !validID(channelID) || len(payload) == 0 || len(payload) > maxPaymentHTTPBody || signature == "" {
		return "", ErrInvalid
	}
	var method, signingRef string
	err := s.db.QueryRowContext(ctx, `SELECT method,CAST(signing_ref AS CHAR) FROM payment_channels
 WHERE id=UNHEX(?) AND state='enabled'`, channelID).Scan(&method, &signingRef)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	switch method {
	case "stripe":
		provider, err := loadStripeProvider(signingRef)
		if err != nil {
			return "", err
		}
		defer clear(provider.secretKey)
		defer clear(provider.webhookSecret)
		event, err := provider.verifyWebhook(payload, signature)
		if err != nil {
			return "", err
		}
		event.MethodID = channelID
		if event.Failure != "" {
			return "", s.recordStripeFailure(ctx, event)
		}
		return s.bookProviderPayment(ctx, event, "stripe")
	default:
		return "", ErrNotFound
	}
}
