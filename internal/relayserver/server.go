package relayserver

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ProtocolVersion      = "1"
	RelayResultHeader    = "X-Nexora-Relay-Result"
	RelayResultProxied   = "proxied"
	RelayResultError     = "error"
	maxRegistrationBytes = 8 << 10
	maxHeaderBytes       = 64 << 10
)

var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"content-length":      true,
	"host":                true,
}

type pendingRequest struct {
	ID           string
	SenderOrigin string
	TargetOrigin string
	Method       string
	Path         string
	Headers      http.Header
	Body         []byte
	CreatedAt    time.Time
	Dispatched   bool
	Completed    bool
	Response     *proxyResponse
	Done         chan struct{}
}

type proxyResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

type instancePresence struct {
	seen time.Time
	ip   string
}

// Server implements the NP/1 relay protocol. It is an untrusted transport:
// tunneled requests and responses are forwarded verbatim so instances still
// verify NP/1 signatures and local authorization themselves.
type Server struct {
	cfg    Config
	logger *slog.Logger
	store  *Store
	mux    *http.ServeMux

	mu       sync.Mutex
	requests map[string]*pendingRequest
	queues   map[string][]string
	waiters  map[string]map[chan struct{}]struct{}

	startedAt      time.Time
	bytesIn        atomic.Int64
	bytesOut       atomic.Int64
	statsMu        sync.Mutex
	lastSeen       map[string]instancePresence
	lastSampleTime time.Time
	lastCPU        cpuSample
	lastRx         int64
	lastTx         int64
	trustedProxies []*net.IPNet

	tunnelRequestsTotal    atomic.Int64
	tunnelRequestsProxied  atomic.Int64
	tunnelRequestsTimedOut atomic.Int64
	tunnelResponsesTotal   atomic.Int64
}

// New constructs a relay server and loads its instance registry.
func New(cfg Config, logger *slog.Logger) (*Server, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	if err := cfg.EnsureDataDir(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	store, err := newStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:            cfg,
		logger:         logger,
		store:          store,
		mux:            http.NewServeMux(),
		requests:       map[string]*pendingRequest{},
		queues:         map[string][]string{},
		waiters:        map[string]map[chan struct{}]struct{}{},
		startedAt:      time.Now().UTC(),
		lastSeen:       map[string]instancePresence{},
		trustedProxies: parseTrustedProxies(cfg.TrustedProxies),
	}
	s.registerRoutes()
	return s, nil
}

// Handler returns the HTTP handler for the relay.
func (s *Server) Handler() http.Handler {
	return s
}

// Config returns the normalized relay configuration.
func (s *Server) Config() Config {
	return s.cfg
}

// RegisteredInstances returns the number of registered instances.
func (s *Server) RegisteredInstances() int {
	return s.store.Count()
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /", s.handleRoot)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /relay/v1/status", s.handleStatus)
	s.mux.HandleFunc("POST /relay/v1/instances/register", s.handleRegisterInstance)
	s.mux.HandleFunc("POST /relay/v1/instances/rotate-token", s.handleRotateToken)
	s.mux.HandleFunc("POST /relay/v1/tunnel/request", s.handleTunnelRequest)
	s.mux.HandleFunc("POST /relay/v1/connect", s.handleConnect)
	s.mux.HandleFunc("POST /relay/v1/tunnel/response", s.handleTunnelResponse)
	s.mux.HandleFunc("GET /admin", s.handleAdminPage)
	s.mux.HandleFunc("GET /admin/", s.handleAdminPage)
	s.mux.HandleFunc("GET /relay/v1/admin/overview", s.handleAdminOverview)
	s.mux.HandleFunc("PATCH /relay/v1/admin/instances/{id}", s.handleAdminUpdateInstance)
	s.mux.HandleFunc("DELETE /relay/v1/admin/instances/{id}", s.handleAdminDeleteInstance)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r = withClientIP(r, resolveClientIP(r, s.trustedProxies))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	var cr *countingReader
	if r.Body != nil {
		cr = &countingReader{ReadCloser: r.Body}
		r.Body = cr
	}
	cw := &countingResponseWriter{ResponseWriter: w}
	s.mux.ServeHTTP(cw, r)
	if cr != nil {
		s.bytesIn.Add(cr.bytes)
	}
	s.bytesOut.Add(cw.bytes)
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeRelayError(w, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service":  "nexora-relay",
		"protocol": "np-relay/" + ProtocolVersion,
		"version":  Version,
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "nexora-relay", "version": Version})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	pending := len(s.requests)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"protocol":  "np-relay/" + ProtocolVersion,
		"version":   Version,
		"relay":     s.cfg.ExternalURL,
		"instances": s.store.Count(),
		"pending":   pending,
		"limits": map[string]any{
			"maxBodyBytes":       s.cfg.MaxBodyBytes,
			"maxResponseBytes":   s.cfg.MaxResponseBytes,
			"maxPendingRequests": s.cfg.MaxPendingRequests,
			"maxConnectBytes":    s.cfg.MaxConnectBytes,
			"longPollSeconds":    s.cfg.LongPollSeconds,
			"requestTimeoutSecs": s.cfg.RequestTimeoutSeconds,
			"requestTTLSeconds":  s.cfg.RequestTTLSeconds,
			"registrationGated":  s.cfg.RegistrationToken != "",
		},
	})
}

func (s *Server) authenticate(r *http.Request) (*Instance, bool) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < 7 || !strings.EqualFold(header[:7], "bearer ") {
		return nil, false
	}
	token := strings.TrimSpace(header[7:])
	if token == "" {
		return nil, false
	}
	inst, ok := s.store.LookupTokenHash(hashToken(token))
	if !ok {
		return nil, false
	}
	return inst, true
}

func (s *Server) requireInstance(w http.ResponseWriter, r *http.Request) (*Instance, bool) {
	inst, ok := s.authenticate(r)
	if !ok {
		writeRelayError(w, http.StatusUnauthorized, "unauthorized", "valid relay instance token required")
		return nil, false
	}
	if inst.Disabled {
		writeRelayError(w, http.StatusForbidden, "instance_disabled", "this instance is disabled on the relay")
		return nil, false
	}
	s.touchInstance(inst.Origin, clientIP(r))
	return inst, true
}

func (s *Server) handleRegisterInstance(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Origin            string `json:"origin"`
		Name              string `json:"name"`
		RegistrationToken string `json:"registration_token"`
	}
	if err := decodeLimitedJSON(r, &input, maxRegistrationBytes); err != nil {
		writeRelayError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if s.cfg.RegistrationToken != "" {
		if subtle.ConstantTimeCompare([]byte(input.RegistrationToken), []byte(s.cfg.RegistrationToken)) != 1 {
			writeRelayError(w, http.StatusForbidden, "invalid_registration_token", "relay registration token is required")
			return
		}
	}
	origin, err := NormalizeOrigin(input.Origin)
	if err != nil {
		writeRelayError(w, http.StatusUnprocessableEntity, "invalid_origin", err.Error())
		return
	}
	name := strings.TrimSpace(input.Name)
	if len(name) > 100 {
		writeRelayError(w, http.StatusUnprocessableEntity, "validation_error", "name must be at most 100 characters")
		return
	}
	if name == "" {
		name = origin
	}
	token := randomToken()
	inst, err := s.store.Register(origin, name, hashToken(token))
	if errors.Is(err, ErrOriginTaken) {
		writeRelayError(w, http.StatusConflict, "origin_already_registered", "this origin is already registered; rotate its token with the existing token instead")
		return
	}
	if err != nil {
		s.logger.Error("register relay instance", "origin", origin, "error", err)
		writeRelayError(w, http.StatusInternalServerError, "internal_error", "could not register instance")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"instanceId": inst.ID,
		"origin":     inst.Origin,
		"name":       inst.Name,
		"token":      token,
		"relay":      s.cfg.ExternalURL,
	})
}

func (s *Server) handleRotateToken(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.requireInstance(w, r)
	if !ok {
		return
	}
	token := randomToken()
	if err := s.store.RotateToken(inst.Origin, hashToken(token)); err != nil {
		s.logger.Error("rotate relay token", "origin", inst.Origin, "error", err)
		writeRelayError(w, http.StatusInternalServerError, "internal_error", "could not rotate token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"origin": inst.Origin,
		"token":  token,
		"relay":  s.cfg.ExternalURL,
	})
}

type tunnelRequestWire struct {
	Target    string              `json:"target"`
	Method    string              `json:"method"`
	Path      string              `json:"path"`
	Headers   map[string][]string `json:"headers"`
	Body      string              `json:"body"`
	TimeoutMS int                 `json:"timeout_ms,omitempty"`
}

type tunnelRequestDelivered struct {
	ID      string              `json:"id"`
	Sender  string              `json:"sender"`
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

type tunnelResponseWire struct {
	ID      string              `json:"id"`
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

func (s *Server) handleTunnelRequest(w http.ResponseWriter, r *http.Request) {
	sender, ok := s.requireInstance(w, r)
	if !ok {
		return
	}
	maxWire := s.cfg.MaxBodyBytes*2 + 2<<20
	var input tunnelRequestWire
	if err := decodeLimitedJSON(r, &input, maxWire); err != nil {
		writeRelayError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if int64(len(input.Body)) > (s.cfg.MaxBodyBytes*4)/3+16 {
		writeRelayError(w, http.StatusRequestEntityTooLarge, "too_large", "request body exceeds relay limit")
		return
	}
	body, err := base64.StdEncoding.DecodeString(input.Body)
	if err != nil {
		writeRelayError(w, http.StatusBadRequest, "invalid_body", "body must be base64 encoded")
		return
	}
	if int64(len(body)) > s.cfg.MaxBodyBytes {
		writeRelayError(w, http.StatusRequestEntityTooLarge, "too_large", "request body exceeds relay limit")
		return
	}
	target, err := NormalizeOrigin(input.Target)
	if err != nil {
		writeRelayError(w, http.StatusUnprocessableEntity, "invalid_target", err.Error())
		return
	}
	if target == sender.Origin {
		writeRelayError(w, http.StatusUnprocessableEntity, "self_target", "an instance cannot tunnel requests to itself")
		return
	}
	targetInst, exists := s.store.GetByOrigin(target)
	if !exists {
		writeRelayError(w, http.StatusNotFound, "target_not_registered", "target instance is not registered with this relay")
		return
	}
	if targetInst.Disabled {
		writeRelayError(w, http.StatusForbidden, "target_disabled", "target instance is disabled on this relay")
		return
	}
	method := strings.ToUpper(strings.TrimSpace(input.Method))
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead:
	default:
		writeRelayError(w, http.StatusUnprocessableEntity, "invalid_method", "unsupported HTTP method")
		return
	}
	if !strings.HasPrefix(input.Path, "/") || len(input.Path) > 4096 || strings.ContainsAny(input.Path, "\r\n") {
		writeRelayError(w, http.StatusUnprocessableEntity, "invalid_path", "path must start with / and be at most 4096 bytes")
		return
	}
	headers := sanitizeHeaders(input.Headers)

	timeout := s.cfg.RequestTimeoutSeconds * 1000
	if input.TimeoutMS > 0 {
		timeout = input.TimeoutMS
	}
	if timeout < 1000 {
		timeout = 1000
	}
	if maxTimeout := s.cfg.RequestTimeoutSeconds * 1000; timeout > maxTimeout {
		timeout = maxTimeout
	}

	now := time.Now().UTC()
	req := &pendingRequest{
		ID:           randomHex(16),
		SenderOrigin: sender.Origin,
		TargetOrigin: target,
		Method:       method,
		Path:         input.Path,
		Headers:      headers,
		Body:         body,
		CreatedAt:    now,
		Done:         make(chan struct{}),
	}

	s.mu.Lock()
	if len(s.requests) >= s.cfg.MaxPendingRequests {
		s.mu.Unlock()
		writeRelayError(w, http.StatusServiceUnavailable, "relay_busy", "relay has too many pending requests")
		return
	}
	s.requests[req.ID] = req
	s.queues[target] = append(s.queues[target], req.ID)
	s.notifyLocked(target)
	s.mu.Unlock()
	s.tunnelRequestsTotal.Add(1)

	timer := time.NewTimer(time.Duration(timeout) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-req.Done:
		resp := req.Response
		if resp == nil {
			writeRelayError(w, http.StatusBadGateway, "internal_error", "missing target response")
			return
		}
		s.tunnelRequestsProxied.Add(1)
		writeProxiedResponse(w, req.Method, resp)
	case <-timer.C:
		s.mu.Lock()
		if req.Completed {
			resp := req.Response
			s.mu.Unlock()
			if resp != nil {
				s.tunnelRequestsProxied.Add(1)
				writeProxiedResponse(w, req.Method, resp)
				return
			}
		} else {
			delete(s.requests, req.ID)
			s.mu.Unlock()
		}
		if r.Context().Err() != nil {
			return
		}
		s.tunnelRequestsTimedOut.Add(1)
		writeRelayError(w, http.StatusGatewayTimeout, "target_timeout", "target instance did not respond before the relay timeout")
	case <-r.Context().Done():
		s.removeRequest(req.ID)
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.requireInstance(w, r)
	if !ok {
		return
	}
	var input struct {
		WaitSeconds *int `json:"wait_seconds"`
	}
	if r.Body != nil {
		if err := decodeLimitedJSON(r, &input, 4096); err != nil && !errors.Is(err, io.EOF) {
			writeRelayError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
			return
		}
	}
	wait := s.cfg.LongPollSeconds
	if input.WaitSeconds != nil {
		wait = *input.WaitSeconds
		if wait < 0 {
			wait = 0
		}
	}
	if wait > s.cfg.LongPollSeconds {
		wait = s.cfg.LongPollSeconds
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		now := time.Now()
		s.mu.Lock()
		reqs := s.popQueuedLocked(inst.Origin, 10, now, s.cfg.MaxConnectBytes)
		if len(reqs) == 0 {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]any{"requests": []tunnelRequestDelivered{}})
				return
			}
			waiter := make(chan struct{}, 1)
			if s.waiters[inst.Origin] == nil {
				s.waiters[inst.Origin] = map[chan struct{}]struct{}{}
			}
			s.waiters[inst.Origin][waiter] = struct{}{}
			s.mu.Unlock()

			timer := time.NewTimer(remaining)
			select {
			case <-waiter:
			case <-timer.C:
			case <-r.Context().Done():
				timer.Stop()
				s.removeWaiter(inst.Origin, waiter)
				return
			}
			timer.Stop()
			s.removeWaiter(inst.Origin, waiter)
			continue
		}
		s.mu.Unlock()
		out := make([]tunnelRequestDelivered, 0, len(reqs))
		for _, req := range reqs {
			out = append(out, tunnelRequestDelivered{
				ID:      req.ID,
				Sender:  req.SenderOrigin,
				Method:  req.Method,
				Path:    req.Path,
				Headers: req.Headers,
				Body:    base64.StdEncoding.EncodeToString(req.Body),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"requests": out})
		return
	}
}

func (s *Server) handleTunnelResponse(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.requireInstance(w, r)
	if !ok {
		return
	}
	maxWire := s.cfg.MaxResponseBytes*2 + 2<<20
	var input tunnelResponseWire
	if err := decodeLimitedJSON(r, &input, maxWire); err != nil {
		writeRelayError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if input.Status < 200 || input.Status > 599 {
		writeRelayError(w, http.StatusUnprocessableEntity, "invalid_status", "status must be between 200 and 599")
		return
	}
	if int64(len(input.Body)) > (s.cfg.MaxResponseBytes*4)/3+16 {
		writeRelayError(w, http.StatusRequestEntityTooLarge, "too_large", "response body exceeds relay limit")
		return
	}
	body, err := base64.StdEncoding.DecodeString(input.Body)
	if err != nil {
		writeRelayError(w, http.StatusBadRequest, "invalid_body", "body must be base64 encoded")
		return
	}
	if int64(len(body)) > s.cfg.MaxResponseBytes {
		writeRelayError(w, http.StatusRequestEntityTooLarge, "too_large", "response body exceeds relay limit")
		return
	}
	resp := &proxyResponse{StatusCode: input.Status, Header: sanitizeHeaders(input.Headers), Body: body}
	s.mu.Lock()
	req, exists := s.requests[input.ID]
	if !exists || req.TargetOrigin != inst.Origin || req.Completed {
		s.mu.Unlock()
		writeRelayError(w, http.StatusNotFound, "request_not_found", "pending request not found")
		return
	}
	req.Response = resp
	req.Completed = true
	delete(s.requests, req.ID)
	close(req.Done)
	s.mu.Unlock()
	s.tunnelResponsesTotal.Add(1)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) notifyLocked(origin string) {
	for ch := range s.waiters[origin] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *Server) removeWaiter(origin string, waiter chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.waiters[origin], waiter)
	if len(s.waiters[origin]) == 0 {
		delete(s.waiters, origin)
	}
}

func (s *Server) popQueuedLocked(origin string, limit int, now time.Time, maxBytes int64) []*pendingRequest {
	ids := s.queues[origin]
	if len(ids) == 0 {
		return nil
	}
	out := make([]*pendingRequest, 0, limit)
	remaining := make([]string, 0, len(ids))
	var used int64
	for _, id := range ids {
		req, exists := s.requests[id]
		if !exists || req.Dispatched {
			continue
		}
		if now.Sub(req.CreatedAt) > time.Duration(s.cfg.RequestTTLSeconds)*time.Second {
			delete(s.requests, id)
			continue
		}
		// Keep each connect response small enough for Cloudflare Tunnel and
		// similar reverse proxies; always deliver at least one request so a
		// single large body cannot starve.
		encoded := int64(base64.StdEncoding.EncodedLen(len(req.Body))) + 1024
		if len(out) >= limit || (len(out) > 0 && maxBytes > 0 && used+encoded > maxBytes) {
			remaining = append(remaining, id)
			continue
		}
		req.Dispatched = true
		out = append(out, req)
		used += encoded
	}
	if len(remaining) == 0 {
		delete(s.queues, origin)
	} else {
		s.queues[origin] = remaining
	}
	return out
}

func (s *Server) removeRequest(id string) {
	s.mu.Lock()
	delete(s.requests, id)
	s.mu.Unlock()
}

// clearTargetQueue drops queued requests for an instance that was disabled or
// removed. In-flight senders will time out cleanly without receiving data.
func (s *Server) clearTargetQueue(origin string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.queues[origin] {
		delete(s.requests, id)
	}
	delete(s.queues, origin)
}

func sanitizeHeaders(in map[string][]string) http.Header {
	out := http.Header{}
	total := 0
	for key, values := range in {
		name := strings.TrimSpace(key)
		if name == "" || strings.ContainsAny(name, "\r\n:") {
			continue
		}
		canonical := http.CanonicalHeaderKey(name)
		lower := strings.ToLower(canonical)
		if hopByHopHeaders[lower] || strings.HasPrefix(lower, "x-nexora-relay-") {
			continue
		}
		for _, value := range values {
			if len(value) > 8192 || total+len(value) > maxHeaderBytes {
				continue
			}
			total += len(value)
			out.Add(canonical, value)
		}
	}
	return out
}

func writeProxiedResponse(w http.ResponseWriter, method string, resp *proxyResponse) {
	for key, values := range sanitizeHeaders(resp.Header) {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.Header().Set(RelayResultHeader, RelayResultProxied)
	w.WriteHeader(resp.StatusCode)
	if method != http.MethodHead {
		_, _ = w.Write(resp.Body)
	}
}

func decodeLimitedJSON(r *http.Request, dst any, limit int64) error {
	if r.Body == nil {
		return io.EOF
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return errors.New("request body is too large")
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return io.EOF
	}
	return json.Unmarshal(data, dst)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeRelayError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set(RelayResultHeader, RelayResultError)
	writeJSON(w, status, map[string]any{
		"error": map[string]any{"code": code, "message": message},
	})
}
