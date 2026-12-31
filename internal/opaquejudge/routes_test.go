package opaquejudge

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	judge "github.com/bytemare/opaque"

	"github.com/ovumcy/ovumcy-sync-community/internal/api"
	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// The routes of the sign-in, driven over HTTP by the other implementation's
// client.

const (
	owner         = "owner@example.com"
	ownerPassword = "a long pass phrase of the owner"
	bcryptOwner   = "older@example.com"
	serverName    = "sync.example.org"
)

type routes struct {
	t       *testing.T
	handler http.Handler
	store   *db.Store
	raw     *sql.DB
	auth    *services.AuthService
	sync    *services.SyncService
	totp    *services.TOTPService
	server  *opaque.Server
	logged  *bytes.Buffer
	// addresses counts the client addresses given out by from.
	addresses int
	fieldKey  []byte
	options   routeOptions
}

type routeOptions struct {
	limit            int
	withoutTOTP      bool
	registrationOff  bool
	allowedOrigin    string
	allowedHosts     []string
	additionalKeySet bool
}

func newRoutes(t *testing.T, options routeOptions) *routes {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sync.db")
	store, err := db.Open(path)
	must(t, err)
	t.Cleanup(func() { _ = store.Close() })
	must(t, store.ApplyMigrations(ctx))
	raw, err := sql.Open("sqlite", path)
	must(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	_, err = raw.Exec(`PRAGMA busy_timeout = 5000`)
	must(t, err)

	fieldKey := random(32)
	if options.additionalKeySet {
		_, err := services.ReplaceSignInKeys(ctx, store, fieldKey, nil, true, false)
		must(t, err)
		_, err = services.ReplaceSignInKeys(ctx, store, fieldKey, nil, true, false)
		must(t, err)
	}
	r := &routes{t: t, store: store, raw: raw, logged: &bytes.Buffer{}, fieldKey: fieldKey, options: options}
	r.serve()
	return r
}

// serve starts the server on the database as it is; a second call is a restart.
func (r *routes) serve() {
	r.t.Helper()
	keys, err := services.OpenSignInKeys(context.Background(), r.store, r.fieldKey, nil)
	must(r.t, err)
	r.server, err = services.NewSignInServer(keys)
	must(r.t, err)

	r.auth = services.NewAuthService(r.store, 24*time.Hour)
	r.auth.AttachOpaque(r.server)
	r.sync = services.NewSyncService(r.store, services.SyncOptions{MaxDevices: 5, MaxBlobBytes: 1 << 20})
	r.totp = nil
	if !r.options.withoutTOTP {
		r.totp = services.NewTOTPService(r.store, r.auth, r.fieldKey, "test")
		r.auth.AttachTOTPChallengeIssuer(r.totp)
		r.sync.AttachTOTPCodeVerifier(r.totp)
	}
	r.handler = api.NewServer(r.auth, r.sync,
		services.NewManagedBridgeService(r.store, r.auth), r.totp, api.ServerOptions{
			AuthRateLimitCount: max(r.options.limit, 1), AuthRateLimitWindow: time.Hour, MaxBlobBytes: 1 << 20,
			SyncRateLimitCount: 100, SyncRateLimitWindow: time.Hour,
			RegistrationDisabled: r.options.registrationOff, AllowedOrigins: []string{r.options.allowedOrigin}, AllowedHosts: r.options.allowedHosts,
			Logger: slog.New(slog.NewTextHandler(r.logged, nil)),
		})
}

func (r *routes) exec(query string, args ...any) {
	r.t.Helper()
	_, err := r.raw.Exec(query, args...)
	must(r.t, err)
}

func (r *routes) count(query string, args ...any) (count int) {
	r.t.Helper()
	must(r.t, r.raw.QueryRow(query, args...).Scan(&count))
	return count
}

// send posts body as it is; edit may change the request.
func (r *routes) send(path string, body []byte, edit func(*http.Request)) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if edit != nil {
		edit(request)
	}
	answer := httptest.NewRecorder()
	r.handler.ServeHTTP(answer, request)
	return answer
}

func (r *routes) post(path string, payload map[string]string) *httptest.ResponseRecorder {
	return r.send(path, encode(r.t, payload), nil)
}

func encode(t *testing.T, payload any) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	must(t, err)
	return body
}

func decode(t *testing.T, answer *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(answer.Body.Bytes(), &payload); err != nil {
		t.Fatalf("%d %s: %v", answer.Code, answer.Body, err)
	}
	return payload
}

func wants(t *testing.T, answer *httptest.ResponseRecorder, status int, key string) {
	t.Helper()
	if answer.Code != status || (key != "" && decode(t, answer)["error"] != key) {
		t.Fatalf("got %d %s, want %d %s", answer.Code, answer.Body, status, key)
	}
}

func proofOf(text string) func(*http.Request) {
	return func(request *http.Request) { request.Header.Set("Ovumcy-Proof", text) }
}

// register goes through both requests of a registration with a record.
func (r *routes) register(login, password string) *httptest.ResponseRecorder {
	r.t.Helper()
	ticket, record := r.newRecord(login, password)
	return r.post("/auth/register", map[string]string{"login": login, "ticket": ticket, "registration_record": record})
}

func (r *routes) newRecord(login, password string) (ticket, record string) {
	r.t.Helper()
	client := newClient(r.t, "")
	request, err := client.RegistrationInit([]byte(password))
	must(r.t, err)
	answer := r.post("/auth/opaque/register", map[string]string{"login": login, "registration_request": b64(request.Serialize())})
	wants(r.t, answer, http.StatusOK, "")
	payload := decode(r.t, answer)
	return payload["ticket"].(string), newRecord(r.t, client, payload["registration_response"].(string))
}

func (r *routes) registered(login string) (accountID string) {
	r.t.Helper()
	answer := r.register(login, ownerPassword)
	wants(r.t, answer, http.StatusCreated, "")
	return decode(r.t, answer)["account_id"].(string)
}

// begun is a sign-in whose first request is answered.
type begun struct {
	client *judge.Client
	ticket string
	ke2    string
}

func ke1Of(t *testing.T, password string) (*judge.Client, string) {
	t.Helper()
	return ke1For(t, serverName, password)
}

// ke1For is ke1Of for an app that connected to name.
func ke1For(t *testing.T, name, password string) (*judge.Client, string) {
	t.Helper()
	return ke1To(t, "sign-in", name, password)
}

// ke1To is ke1For for a proof with another purpose.
func ke1To(t *testing.T, purpose, name, password string) (*judge.Client, string) {
	t.Helper()
	client := newClient(t, "ovumcy/v2/opaque-context/sync/1/"+purpose+"/"+name)
	ke1, err := client.GenerateKE1([]byte(password))
	must(t, err)
	return client, b64(ke1.Serialize())
}

func (r *routes) start(login, password, device string) (begun, *httptest.ResponseRecorder) {
	r.t.Helper()
	client, ke1 := ke1Of(r.t, password)
	return r.startWith(client, ke1, serverName, login, device)
}

func (r *routes) startWith(client *judge.Client, ke1, name, login, device string) (begun, *httptest.ResponseRecorder) {
	r.t.Helper()
	payload := map[string]string{"login": login, "purpose": "sign-in", "ke1": ke1, "server_name": name}
	if device != "" {
		payload["device_id"] = device
	}
	answer := r.post("/auth/opaque/start", payload)
	if answer.Code != http.StatusOK {
		return begun{}, answer
	}
	got := decode(r.t, answer)
	return begun{client: client, ticket: got["ticket"].(string), ke2: got["ke2"].(string)}, answer
}

// proof is the header for body, or an error when the password is wrong.
func (b begun) proof(t *testing.T, body []byte) (string, error) {
	t.Helper()
	proof, _, err := b.proofTo(t, "sign-in", "", body)
	return proof, err
}

// proofTo is proof for another purpose and target; it gives the session key too.
func (b begun) proofTo(t *testing.T, purpose, target string, body []byte) (string, []byte, error) {
	t.Helper()
	ke2, err := b.client.Deserialize.KE2(unb64(t, b.ke2))
	must(t, err)
	ke3, sessionKey, _, err := b.client.GenerateKE3(ke2, nil, nil)
	if err != nil {
		return "", nil, err
	}
	return b.ticket + "." + b64(ke3.Serialize()) + "." + confirmation(sessionKey, purpose, target, body), sessionKey, nil
}

func (r *routes) proven(login string, body []byte) string {
	r.t.Helper()
	begun, answer := r.start(login, ownerPassword, "")
	wants(r.t, answer, http.StatusOK, "")
	proof, err := begun.proof(r.t, body)
	must(r.t, err)
	return proof
}

func (r *routes) signIn(login string) *httptest.ResponseRecorder {
	r.t.Helper()
	body := encode(r.t, map[string]string{"login": login})
	return r.send("/auth/login", body, proofOf(r.proven(login, body)))
}

func TestARecordTakesThePlaceOfThePassword(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 20})
	accountID := r.registered(owner)
	if r.count(`SELECT COUNT(*) FROM accounts WHERE id = ? AND password_hash LIKE 'opaque1$%'`, accountID) != 1 {
		t.Fatal("the account has no record")
	}
	// The name in another case is the same name.
	answer := r.signIn(strings.ToUpper(owner))
	wants(t, answer, http.StatusOK, "")
	if got := decode(t, answer); got["account_id"] != accountID || got["session_token"] == "" {
		t.Fatalf("got %v", got)
	}
	begun, answer := r.start(owner, "a wrong pass phrase", "")
	wants(t, answer, http.StatusOK, "")
	if _, err := begun.proof(t, nil); err == nil {
		t.Fatal("a wrong password gets past the server's answer")
	}
	wants(t, r.post("/auth/login", map[string]string{"login": owner, "password": ownerPassword}), http.StatusUnauthorized, "invalid_credentials")

	// An account with a bcrypt hash goes on as before.
	wants(t, r.post("/auth/register", map[string]string{"login": bcryptOwner, "password": ownerPassword}), http.StatusCreated, "")
	wants(t, r.post("/auth/login", map[string]string{"login": bcryptOwner, "password": ownerPassword}), http.StatusOK, "")

	ticket, record := r.newRecord(owner, ownerPassword)
	taken := map[string]string{"login": owner, "ticket": ticket, "registration_record": record}
	wants(t, r.post("/auth/register", taken), http.StatusBadRequest, "registration_failed")
}

func TestAStartTellsNoAccountFromAnother(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 50, additionalKeySet: true})
	r.registered(owner)
	gone := r.registered("gone@example.com")
	r.exec(`UPDATE accounts SET password_hash = replace(password_hash, substr(password_hash, 9, 16), 'ffffffffffffffff') WHERE id = ?`, gone)
	wants(t, r.post("/auth/register", map[string]string{"login": bcryptOwner, "password": ownerPassword}), http.StatusCreated, "")
	r.exec(`INSERT INTO accounts (id, login, password_hash, mode, created_at) VALUES ('m', 'managed:m', 'managed_service_only', 'managed', '2026-12-30T00:00:00Z')`)

	shape := func(login string) string {
		_, answer := r.start(login, "a wrong pass phrase", "")
		lengths := map[string]int{}
		for key, value := range decode(t, answer) {
			lengths[key] = len(fmt.Sprint(value))
		}
		return fmt.Sprint(answer.Code, lengths, answer.Header())
	}
	want := shape(owner)
	for _, login := range []string{"nobody@example.com", bcryptOwner, "gone@example.com", "managed:m"} {
		if got := shape(login); got != want {
			t.Errorf("%s: got %s, want %s", login, got, want)
		}
	}
}

func TestEveryStartCountsUntilItsProofIsGood(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	address := 0
	r.registered(owner)
	// Another address each time, so only the name's budget can end this.
	from := func(login string) *httptest.ResponseRecorder {
		address++
		_, ke1 := ke1Of(t, "a guess")
		body := encode(t, map[string]string{"login": login, "purpose": "sign-in", "ke1": ke1, "server_name": serverName})
		return r.send("/auth/opaque/start", body, func(request *http.Request) {
			request.RemoteAddr = fmt.Sprintf("198.51.100.%d:1", address)
		})
	}
	for range 4 {
		wants(t, r.signIn(owner), http.StatusOK, "")
	}
	for _, login := range []string{owner, "nobody@example.com"} {
		for range 3 {
			wants(t, from(login), http.StatusOK, "")
		}
		answer := from(login)
		wants(t, answer, http.StatusTooManyRequests, "rate_limited")
		if answer.Header().Get("Retry-After") == "" {
			t.Fatal("no Retry-After")
		}
	}
	// The password shares the name's budget.
	wants(t, r.post("/auth/login", map[string]string{"login": owner, "password": "x"}), http.StatusTooManyRequests, "rate_limited")
	client := newClient(t, "")
	request, err := client.RegistrationInit([]byte("a guess"))
	must(t, err)
	wants(t, r.post("/auth/opaque/register", map[string]string{"login": owner, "registration_request": b64(request.Serialize())}), http.StatusTooManyRequests, "rate_limited")
}

func TestAnAddressHasOneBudgetForSignIns(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	for i := range 3 {
		_, answer := r.start(fmt.Sprintf("name%d@example.com", i), "x", "")
		wants(t, answer, http.StatusOK, "")
	}
	_, answer := r.start("another@example.com", "x", "")
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
}

// Proofs that do not open have a budget per address of their own, and past it
// none is opened: a good one is refused with its ticket unmarked.
func TestProofsThatDoNotOpenHaveABudgetPerAddress(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 3})
	r.registered(owner)
	body := encode(t, map[string]string{"login": owner})
	used := r.proven(owner, body)
	unused := r.proven(owner, body)
	r.start(owner, "x", "")
	// The starts of the address are spent; that refuses no good proof.
	wants(t, r.send("/auth/login", body, proofOf(used)), http.StatusOK, "")
	for range 3 {
		wants(t, r.send("/auth/login", body, proofOf(used)), http.StatusConflict, "proof_used")
	}
	wants(t, r.send("/auth/login", body, proofOf(unused)), http.StatusTooManyRequests, "rate_limited")
	if r.count(`SELECT COUNT(*) FROM opaque_used_tickets`) != 1 {
		t.Fatal("a proof was opened past the budget")
	}
	answer := r.send("/auth/login", body, func(request *http.Request) {
		proofOf(unused)(request)
		request.RemoteAddr = "198.51.100.1:1"
	})
	wants(t, answer, http.StatusOK, "")
}

func TestARegistrationRequestCountsUntilTheRecordIsStored(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 2})
	// Both requests for a record are left open, the second one for a free name
	// is finished and gives its attempt back.
	r.newRecord(owner, "a guess")
	wants(t, r.register(owner, ownerPassword), http.StatusCreated, "")
	_, answer := r.start(owner, ownerPassword, "")
	wants(t, answer, http.StatusOK, "")
	_, answer = r.start(owner, ownerPassword, "")
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
}

func TestAProofIsGoodForOneRequest(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 50})
	r.registered(owner)
	body := encode(t, map[string]string{"login": owner})

	proof := r.proven(owner, body)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusOK, "")
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_used")

	// One changed byte is refused, and that uses the ticket up.
	proof = r.proven(owner, body)
	wants(t, r.send("/auth/login", append(slices.Clone(body), ' '), proofOf(proof)), http.StatusUnauthorized, "invalid_credentials")
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_used")

	// So does a body that is not read to its end.
	proof = r.proven(owner, body)
	wants(t, r.send("/auth/login", bytes.Repeat([]byte(" "), 5<<10), proofOf(proof)), http.StatusRequestEntityTooLarge, "payload_too_large")
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_used")

	for range 10 {
		proof = r.proven(owner, body)
		before := r.count(`SELECT COUNT(*) FROM sessions`)
		var wait sync.WaitGroup
		codes := make([]int, 2)
		for i := range codes {
			wait.Go(func() { codes[i] = r.send("/auth/login", body, proofOf(proof)).Code })
		}
		wait.Wait()
		slices.Sort(codes)
		// The account keeps ten sessions at most.
		if !slices.Equal(codes, []int{http.StatusOK, http.StatusConflict}) || r.count(`SELECT COUNT(*) FROM sessions`) > before+1 {
			t.Fatalf("two at once: %v", codes)
		}
	}
}

// The ticket is marked before the server reads the body: the mark is there while
// the body is still on its way, and there is no sign-in without it.
func TestATicketIsMarkedBeforeTheSignInBegins(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 10})
	r.registered(owner)
	body := encode(t, map[string]string{"login": owner})
	const tickets = `SELECT COUNT(*) FROM opaque_used_tickets`

	marked := -1
	proof := r.proven(owner, body)
	answer := r.send("/auth/login", body, func(request *http.Request) {
		proofOf(proof)(request)
		sent := request.Body
		request.Body = struct {
			io.Reader
			io.Closer
		}{readerFunc(func(p []byte) (int, error) {
			if marked < 0 {
				marked = r.count(tickets)
			}
			return sent.Read(p)
		}), sent}
	})
	wants(t, answer, http.StatusOK, "")
	if marked != 1 {
		t.Fatalf("%d tickets are marked at the first byte of the body", marked)
	}

	// A mark that cannot be written refuses the sign-in.
	proof = r.proven(owner, body)
	sessions := r.count(`SELECT COUNT(*) FROM sessions`)
	r.exec(`ALTER TABLE opaque_used_tickets RENAME TO away`)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_expired")
	r.exec(`ALTER TABLE away RENAME TO opaque_used_tickets`)
	if r.count(`SELECT COUNT(*) FROM sessions`) != sessions || r.count(tickets) != 1 {
		t.Fatal("a sign-in without a mark")
	}

	// A sign-in that fails after the mark does not take it back.
	r.exec(`ALTER TABLE pending_password_resets RENAME TO away`)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusInternalServerError, "internal_error")
	r.exec(`ALTER TABLE away RENAME TO pending_password_resets`)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_used")
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// A proof whose first request failed gives no attempt back, whoever sends it
// again.
func TestOnlyTheFirstRequestOfAProofGivesTheAttemptBack(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 2})
	r.registered(owner)
	body := encode(t, map[string]string{"login": owner})
	proof := r.proven(owner, body)
	wants(t, r.send("/auth/login", append(slices.Clone(body), ' '), proofOf(proof)), http.StatusUnauthorized, "invalid_credentials")
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_used")
	_, ke1 := ke1Of(t, ownerPassword)
	start := encode(t, map[string]string{"login": owner, "purpose": "sign-in", "ke1": ke1, "server_name": serverName})
	for i, status := range []int{http.StatusOK, http.StatusTooManyRequests} {
		answer := r.send("/auth/opaque/start", start, func(request *http.Request) {
			request.RemoteAddr = fmt.Sprintf("198.51.100.%d:1", i)
		})
		wants(t, answer, status, "")
	}
}

// Without a session a start is a sign-in and nothing else, and a session that
// is not valid is refused, never taken for none.
func TestAStartWithoutASessionIsASignInOnly(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	r.registered(owner)
	_, ke1 := ke1Of(t, ownerPassword)
	for _, purpose := range []string{
		"change-password", "recovery-code", "totp-enroll", "totp-disable", "delete-account", "cancel-reset",
		"recovery-key", "remove-device", "state-write", "rekey", "state-permission", "register", "reset", "",
	} {
		wants(t, r.post("/auth/opaque/start", map[string]string{"login": owner, "purpose": purpose, "ke1": ke1, "server_name": serverName}), http.StatusBadRequest, "invalid_proof")
	}

	good := encode(t, map[string]string{"login": owner, "purpose": "sign-in", "ke1": ke1, "server_name": serverName})
	for _, value := range []string{"", "Bearer", "Bearer ", "Bearer made-up", "Basic b3duZXI6eA=="} {
		answer := r.send("/auth/opaque/start", good, func(request *http.Request) { request.Header["Authorization"] = []string{value} })
		wants(t, answer, http.StatusUnauthorized, "unauthorized")
	}
	session := decode(t, r.signIn(owner))["session_token"].(string)
	answer := r.send("/auth/opaque/start", good, func(request *http.Request) { request.Header.Set("Authorization", "Bearer "+session) })
	wants(t, answer, http.StatusBadRequest, "invalid_proof")
	wants(t, r.send("/auth/opaque/start", good, nil), http.StatusOK, "")
}

// With ALLOWED_HOSTS set, a sign-in begins only under a name in it. An address
// and localhost, which the Host check lets pass, are no exception.
func TestASignInIsForOneNameOfTheServer(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 7, allowedHosts: []string{"example.com", "Sync.Example.org.", "other.example:8443", "192.168.1.5", "2001:db8:0::5", "[::ffff:192.168.1.5]:8080"}})
	r.registered(owner)
	body := encode(t, map[string]string{"login": owner})
	for _, name := range []string{"sync.example.org", "other.example", "192.168.1.5", "[2001:db8::5]", "[::ffff:c0a8:105]"} {
		client, ke1 := ke1For(t, name, ownerPassword)
		begun, answer := r.startWith(client, ke1, name, owner, "")
		wants(t, answer, http.StatusOK, "")
		proof, err := begun.proof(t, body)
		must(t, err)
		wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusOK, "")
	}

	// The server computes with the name it was sent, and with no other.
	client, ke1 := ke1For(t, "other.example", ownerPassword)
	begun, answer := r.startWith(client, ke1, serverName, owner, "")
	wants(t, answer, http.StatusOK, "")
	if _, err := begun.proof(t, body); err == nil {
		t.Fatal("the answer for one name is good under another")
	}

	for _, name := range []string{"www.sync.example.org", "example.org", "192.168.1.6", "127.0.0.1", "localhost", "[::1]"} {
		_, ke1 := ke1For(t, name, ownerPassword)
		request := encode(t, map[string]string{"login": owner, "purpose": "sign-in", "ke1": ke1, "server_name": name})
		answer := r.send("/auth/opaque/start", request, func(request *http.Request) { request.RemoteAddr = "198.51.100.7:1" })
		wants(t, answer, http.StatusForbidden, "server_name_not_allowed")
	}
	// None of them counted for the name.
	for i, status := range []int{200, 200, 200, 200, 200, 200, 429} {
		_, ke1 := ke1Of(t, "x")
		request := encode(t, map[string]string{"login": owner, "purpose": "sign-in", "ke1": ke1, "server_name": serverName})
		answer := r.send("/auth/opaque/start", request, func(request *http.Request) { request.RemoteAddr = fmt.Sprintf("203.0.113.%d:1", i) })
		wants(t, answer, status, "")
	}

	// Without the list any name goes.
	r = newRoutes(t, routeOptions{limit: 7})
	client, ke1 = ke1For(t, "any.example", ownerPassword)
	_, answer = r.startWith(client, ke1, "any.example", owner, "")
	wants(t, answer, http.StatusOK, "")
}

func TestAProofIsOfTheAccountAsItIsNow(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 50})
	r.registered(owner)
	r.registered("other@example.com")

	// The proof of one account, the name of another.
	body := encode(t, map[string]string{"login": "other@example.com"})
	wants(t, r.send("/auth/login", body, proofOf(r.proven(owner, body))), http.StatusConflict, "proof_expired")
	body = encode(t, map[string]string{"login": "nobody@example.com"})
	wants(t, r.send("/auth/login", body, proofOf(r.proven(owner, body))), http.StatusConflict, "proof_expired")

	// Another credential since the start.
	body = encode(t, map[string]string{"login": owner})
	proof := r.proven(owner, body)
	r.exec(`UPDATE accounts SET password_hash = (SELECT password_hash FROM accounts WHERE login = 'other@example.com') WHERE login = ?`, owner)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_expired")

	// Another one between the check of the proof and the session.
	const late = "late@example.com"
	r.registered(late)
	body = encode(t, map[string]string{"login": late})
	proof = r.proven(late, body)
	sessions := r.count(`SELECT COUNT(*) FROM sessions`)
	r.auth.SetSessionIssueGate(nil, func(string) (func(), bool) {
		r.exec(`UPDATE accounts SET password_hash = (SELECT password_hash FROM accounts WHERE login = 'other@example.com') WHERE login = ?`, late)
		return func() {}, true
	})
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_expired")
	if r.count(`SELECT COUNT(*) FROM sessions`) != sessions {
		t.Fatal("a session for a credential that is gone")
	}
}

func TestMalformedRequestsOfTheSignIn(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	r.registered(owner)
	_, ke1 := ke1Of(t, ownerPassword)
	for name, payload := range map[string]map[string]string{
		"no name":           {"login": " ", "purpose": "sign-in", "ke1": ke1, "server_name": serverName},
		"another purpose":   {"login": owner, "purpose": "change-password", "ke1": ke1, "server_name": serverName},
		"no ke1":            {"login": owner, "purpose": "sign-in", "server_name": serverName},
		"ke1 with a tail":   {"login": owner, "purpose": "sign-in", "ke1": ke1 + "AAAA", "server_name": serverName},
		"no server name":    {"login": owner, "purpose": "sign-in", "ke1": ke1},
		"a port":            {"login": owner, "purpose": "sign-in", "ke1": ke1, "server_name": serverName + ":8443"},
		"upper-case letter": {"login": owner, "purpose": "sign-in", "ke1": ke1, "server_name": "Sync.example.org"},
	} {
		t.Run(name, func(t *testing.T) {
			wants(t, r.post("/auth/opaque/start", payload), http.StatusBadRequest, "invalid_proof")
		})
	}
	wants(t, r.send("/auth/opaque/start", []byte(`{`), nil), http.StatusBadRequest, "invalid_json")
	wants(t, r.send("/auth/opaque/register", []byte(`{`), nil), http.StatusBadRequest, "invalid_json")
	wants(t, r.post("/auth/opaque/register", map[string]string{"login": owner, "registration_request": "x"}), http.StatusBadRequest, "invalid_registration_input")
	wants(t, r.post("/auth/opaque/register", map[string]string{"login": "x"}), http.StatusBadRequest, "invalid_registration_input")

	body := encode(t, map[string]string{"login": owner})
	good := r.proven(owner, body)
	ticket, rest, _ := strings.Cut(good, ".")
	_, confirm, _ := strings.Cut(rest, ".")
	for name, test := range map[string]struct {
		edit   func(*http.Request)
		status int
		key    string
	}{
		"empty":       {proofOf(""), 400, "invalid_proof"},
		"no parts":    {proofOf("x"), 400, "invalid_proof"},
		"too long":    {proofOf(strings.Repeat("x", 513)), 400, "invalid_proof"},
		"two headers": {func(q *http.Request) { q.Header["Ovumcy-Proof"] = []string{good, good} }, 400, "invalid_proof"},
		"compressed": {func(q *http.Request) {
			proofOf(good)(q)
			q.Header.Set("Content-Encoding", "identity")
		}, 400, "invalid_proof"},
		"a short ticket": {proofOf("AAAA." + rest), 400, "invalid_proof"},
		"a made-up one":  {proofOf(b64(random(len(unb64(t, ticket)))) + "." + rest), 409, "proof_expired"},
		"wrong KE3":      {proofOf(ticket + "." + b64(random(32)) + "." + confirm), 401, "invalid_credentials"},
	} {
		t.Run(name, func(t *testing.T) { wants(t, r.send("/auth/login", body, test.edit), test.status, test.key) })
	}
	// None of them has used the ticket up, or written anything.
	if count := r.count(`SELECT COUNT(*) FROM opaque_used_tickets`); count != 0 {
		t.Fatalf("%d tickets are marked without a right KE3", count)
	}
	wants(t, r.send("/auth/login", body, proofOf(good)), http.StatusOK, "")

	both := encode(t, map[string]string{"login": owner, "password": ownerPassword})
	wants(t, r.send("/auth/login", both, proofOf(r.proven(owner, both))), http.StatusBadRequest, "invalid_proof")
	broken := []byte(`{"login"`)
	wants(t, r.send("/auth/login", broken, proofOf(r.proven(owner, broken))), http.StatusBadRequest, "invalid_json")
}

func TestMalformedRegistrationsWithARecord(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 100})
	ticket, record := r.newRecord(owner, ownerPassword)
	good := map[string]string{"login": owner, "ticket": ticket, "registration_record": record}
	for name, test := range map[string]struct {
		field, value string
		status       int
		key          string
	}{
		"beside a password": {"password", ownerPassword, 400, "invalid_registration_input"},
		"another name":      {"login", "other@example.com", 409, "proof_expired"},
		"a reserved name":   {"login", "managed:x", 400, "invalid_registration_input"},
		"no ticket":         {"ticket", "", 400, "invalid_registration_input"},
		"a short record":    {"registration_record", "AAAA", 400, "invalid_registration_input"},
	} {
		t.Run(name, func(t *testing.T) {
			payload := maps.Clone(good)
			payload[test.field] = test.value
			wants(t, r.post("/auth/register", payload), test.status, test.key)
		})
	}

	// The keys are replaced under the running server: the record would be of no
	// use, so nothing is stored.
	r.exec(`UPDATE opaque_server_keys SET key_id = 'another'`)
	wants(t, r.post("/auth/register", good), http.StatusInternalServerError, "internal_error")
	r.exec(`DROP TABLE opaque_server_keys`)
	wants(t, r.post("/auth/register", good), http.StatusInternalServerError, "internal_error")
	if r.count(`SELECT COUNT(*) FROM accounts`) != 0 {
		t.Fatal("an account nobody can sign in to")
	}
}

// The body says whether the request is for a reset, so the address pays for it.
func TestAClosedRegistrationAnswersNoRequestForARecord(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 2, registrationOff: true})
	for range 2 {
		wants(t, r.post("/auth/opaque/register", map[string]string{"login": owner}), http.StatusForbidden, "registration_disabled")
	}
	wants(t, r.post("/auth/opaque/register", map[string]string{"login": owner}), http.StatusTooManyRequests, "rate_limited")
}

func TestTheRegistrationRequestHasABudgetPerAddress(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 1})
	r.newRecord(owner, ownerPassword)
	wants(t, r.post("/auth/opaque/register", map[string]string{"login": "other@example.com"}), http.StatusTooManyRequests, "rate_limited")
}

func TestAProofNeverReplacesTheSecondFactor(t *testing.T) {
	for name, withoutTOTP := range map[string]bool{"with the field key": false, "without it": true} {
		t.Run(name, func(t *testing.T) {
			r := newRoutes(t, routeOptions{limit: 2, withoutTOTP: withoutTOTP})
			r.registered(owner)
			r.exec(`UPDATE accounts SET totp_enabled = 1, totp_secret_encrypted = 'x'`)
			sessions := r.count(`SELECT COUNT(*) FROM sessions`)
			body := encode(t, map[string]string{"login": owner})
			proof := r.proven(owner, body)
			answer := r.send("/auth/login", body, proofOf(proof))
			if withoutTOTP {
				wants(t, answer, http.StatusServiceUnavailable, "totp_not_configured")
			} else {
				wants(t, answer, http.StatusOK, "")
				if got := decode(t, answer); got["totp_challenge"] == nil || got["session_token"] != "" {
					t.Fatalf("got %v", got)
				}
			}
			if r.count(`SELECT COUNT(*) FROM sessions`) != sessions {
				t.Fatal("a session without the second factor")
			}
			again := r.send("/auth/login", body, func(request *http.Request) {
				proofOf(proof)(request)
				request.RemoteAddr = "198.51.100.1:1"
			})
			wants(t, again, http.StatusConflict, "proof_used")
			// The name's budget keeps the attempt.
			_, answer = r.start(owner, ownerPassword, "")
			wants(t, answer, http.StatusOK, "")
			_, answer = r.start(owner, ownerPassword, "")
			wants(t, answer, http.StatusTooManyRequests, "rate_limited")
		})
	}
}

func TestASpentNameStillAnswersItsOwnDevice(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 4})
	accountID := r.registered(owner)
	r.exec(`INSERT INTO devices (account_id, device_id, device_label, created_at, last_seen_at) VALUES (?, 'phone', 'Phone', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')`, accountID)
	from := func(address, login, device string) (begun, *httptest.ResponseRecorder) {
		client, ke1 := ke1Of(t, ownerPassword)
		body := encode(t, map[string]string{"login": login, "purpose": "sign-in", "ke1": ke1, "server_name": serverName, "device_id": device})
		answer := r.send("/auth/opaque/start", body, func(request *http.Request) { request.RemoteAddr = address + ":1" })
		if answer.Code != http.StatusOK {
			return begun{}, answer
		}
		got := decode(t, answer)
		return begun{client: client, ticket: got["ticket"].(string), ke2: got["ke2"].(string)}, answer
	}
	for i := range 4 {
		_, answer := from(fmt.Sprintf("198.51.100.%d", i), owner, "")
		wants(t, answer, http.StatusOK, "")
	}
	_, without := from("198.51.100.10", owner, "")
	wants(t, without, http.StatusTooManyRequests, "rate_limited")
	// An answer to a made-up device would be one more guess.
	_, madeUp := from("198.51.100.11", owner, "made up")
	wants(t, madeUp, http.StatusTooManyRequests, "rate_limited")
	if madeUp.Body.String() != without.Body.String() {
		t.Fatalf("a made-up device reads %s, none reads %s", madeUp.Body, without.Body)
	}

	// More often than the budget: each good proof gives its attempt back.
	body := encode(t, map[string]string{"login": owner})
	for i := range 6 {
		begun, answer := from("198.51.100.20", owner, " phone ")
		wants(t, answer, http.StatusOK, "")
		proof, err := begun.proof(t, body)
		must(t, err)
		if answer = r.send("/auth/login", body, proofOf(proof)); answer.Code != http.StatusOK {
			t.Fatalf("sign-in %d: %d %s", i, answer.Code, answer.Body)
		}
	}
	// Without proofs it ends, for every device of the account together.
	r.exec(`INSERT INTO devices (account_id, device_id, device_label, created_at, last_seen_at) VALUES (?, 'tablet', 'Tablet', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')`, accountID)
	for i := range 4 {
		_, answer := from(fmt.Sprintf("198.51.100.%d", 30+i), owner, "phone")
		wants(t, answer, http.StatusOK, "")
	}
	_, answer := from("198.51.100.40", owner, "tablet")
	wants(t, answer, http.StatusTooManyRequests, "rate_limited")
}

func TestAFullSessionBudgetReadsAsAWrongPassword(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 1})
	r.registered(owner)
	for range 6 {
		wants(t, r.signIn(owner), http.StatusOK, "")
	}
	wants(t, r.signIn(owner), http.StatusUnauthorized, "invalid_credentials")
}

func TestABrokenDatabaseIsAnErrorOfTheServer(t *testing.T) {
	body := encode(t, map[string]string{"login": owner})
	t.Run("devices", func(t *testing.T) {
		r := newRoutes(t, routeOptions{limit: 2})
		r.registered(owner)
		for range 2 {
			r.start(owner, "x", "")
		}
		r.exec(`PRAGMA foreign_keys = OFF`)
		r.exec(`DROP TABLE devices`)
		_, ke1 := ke1Of(t, "x")
		body := encode(t, map[string]string{"login": owner, "purpose": "sign-in", "ke1": ke1, "server_name": serverName, "device_id": "phone"})
		wants(t, r.send("/auth/opaque/start", body, func(request *http.Request) { request.RemoteAddr = "198.51.100.1:1" }), http.StatusInternalServerError, "internal_error")
	})
	t.Run("accounts", func(t *testing.T) {
		r := newRoutes(t, routeOptions{limit: 2})
		r.registered(owner)
		proof := r.proven(owner, body)
		r.exec(`ALTER TABLE accounts RENAME TO away`)
		wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusInternalServerError, "internal_error")
	})
	t.Run("closed", func(t *testing.T) {
		r := newRoutes(t, routeOptions{limit: 10})
		r.registered(owner)
		ticket, record := r.newRecord("new@example.com", ownerPassword)
		proof := r.proven(owner, body)
		must(t, r.store.Close())
		_, answer := r.start(owner, ownerPassword, "")
		wants(t, answer, http.StatusInternalServerError, "internal_error")
		wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_expired")
		wants(t, r.post("/auth/register", map[string]string{"login": "new@example.com", "ticket": ticket, "registration_record": record}), http.StatusInternalServerError, "internal_error")
	})
}

func TestTheBrowserMaySendTheProof(t *testing.T) {
	r := newRoutes(t, routeOptions{allowedOrigin: "https://app.example.com"})
	request := httptest.NewRequest(http.MethodOptions, "/auth/login", nil)
	request.Header.Set("Origin", "https://app.example.com")
	answer := httptest.NewRecorder()
	r.handler.ServeHTTP(answer, request)
	if got := answer.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Ovumcy-Proof") {
		t.Fatalf("allowed headers: %q", got)
	}
}

func TestTheLogHoldsNothingOfTheSignIn(t *testing.T) {
	r := newRoutes(t, routeOptions{limit: 50})
	var standard bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&standard)
	defer log.SetOutput(previous)

	ticket, record := r.newRecord(owner, ownerPassword)
	secrets := []string{owner, ownerPassword, ticket, record}
	registration := r.post("/auth/register", map[string]string{"login": owner, "ticket": ticket, "registration_record": record})
	wants(t, registration, http.StatusCreated, "")
	secrets = append(secrets, decode(t, registration)["session_token"].(string))

	body := encode(t, map[string]string{"login": owner})
	for _, sent := range [][]byte{body, append(slices.Clone(body), ' ')} {
		begun, answer := r.start(owner, ownerPassword, "")
		wants(t, answer, http.StatusOK, "")
		proof, err := begun.proof(t, body)
		must(t, err)
		secrets = append(secrets, begun.ke2)
		secrets = append(secrets, strings.Split(proof, ".")...)
		answer = r.send("/auth/login", sent, proofOf(proof))
		if answer.Code == http.StatusOK {
			secrets = append(secrets, decode(t, answer)["session_token"].(string))
		}
		wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_used")
	}
	r.exec(`DROP TABLE opaque_used_tickets`)
	proof := r.proven(owner, body)
	secrets = append(secrets, strings.Split(proof, ".")...)
	wants(t, r.send("/auth/login", body, proofOf(proof)), http.StatusConflict, "proof_expired")
	var stored, keys string
	must(t, r.raw.QueryRow(`SELECT password_hash FROM accounts`).Scan(&stored))
	must(t, r.raw.QueryRow(`SELECT keys FROM opaque_server_keys`).Scan(&keys))
	secrets = append(secrets, stored, keys)

	entries := r.logged.String() + standard.String()
	for _, event := range []string{"sign_in_start", "register_start", "login", "proof_expired", "proof_used", "could not be marked as used"} {
		if !strings.Contains(entries, event) {
			t.Errorf("no entry with %q", event)
		}
	}
	for _, secret := range secrets {
		if strings.Contains(entries, secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
	if strings.Contains(r.logged.String(), "result=success") && strings.Count(r.logged.String(), "account_id=") == 0 {
		t.Error("a sign-in names no account")
	}
}
