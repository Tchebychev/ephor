package ephor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClientLoginAndDoUsesSessionAndCSRF(t *testing.T) {
	type loginRequest struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	type requestObservation struct {
		method      string
		path        string
		cookie      string
		csrf        string
		origin      string
		contentType string
	}

	loginRequests := make(chan loginRequest, 1)
	mutations := make(chan requestObservation, 1)
	var expectedOrigin string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			var payload loginRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode login request: %v", err)
			}
			loginRequests <- payload
			http.SetCookie(w, &http.Cookie{
				Name:     "ephor_session",
				Value:    "session-sentinel",
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
				MaxAge:   60,
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"csrf_token":"csrf-sentinel"}`)
		case "/api/v1/organizations":
			cookie, err := r.Cookie("ephor_session")
			if err != nil {
				t.Errorf("read session cookie: %v", err)
			}
			cookieValue := ""
			if cookie != nil {
				cookieValue = cookie.Value
			}
			mutations <- requestObservation{
				method:      r.Method,
				path:        r.URL.Path,
				cookie:      cookieValue,
				csrf:        r.Header.Get("X-CSRF-Token"),
				origin:      r.Header.Get("Origin"),
				contentType: r.Header.Get("Content-Type"),
			}
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	expectedOrigin = server.URL

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	if err := client.Login(context.Background(), "admin@example.test", "login-sentinel"); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	response, err := client.Do(context.Background(), http.MethodPost, "organizations", strings.NewReader(`{"name":"demo"}`))
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("Do() status = %d, want %d", response.StatusCode, http.StatusCreated)
	}

	if got := <-loginRequests; got.Email != "admin@example.test" || got.Password != "login-sentinel" {
		t.Fatalf("login payload = %#v, want the configured email and password", got)
	}
	got := <-mutations
	if got.method != http.MethodPost || got.path != "/api/v1/organizations" {
		t.Fatalf("mutation = %s %s, want POST /api/v1/organizations", got.method, got.path)
	}
	if got.cookie != "session-sentinel" {
		t.Fatalf("session cookie = %q, want the login cookie", got.cookie)
	}
	if got.csrf != "csrf-sentinel" || got.origin != expectedOrigin {
		t.Fatalf("mutation headers = csrf %q, origin %q; want session CSRF and %q", got.csrf, got.origin, expectedOrigin)
	}
	if got.contentType != "application/json" {
		t.Fatalf("mutation Content-Type = %q, want application/json", got.contentType)
	}
}

func TestClientDoRequiresLoginBeforeMakingRequests(t *testing.T) {
	var requestCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestCount.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	if _, err := client.Do(context.Background(), http.MethodGet, "auth/me", nil); err == nil {
		t.Fatal("Do() succeeded without a session, want an error")
	}
	if got := requestCount.Load(); got != 0 {
		t.Fatalf("server received %d requests before login, want none", got)
	}
}

func TestClientLoginFailuresDoNotExposeCredentialsOrResponseBodies(t *testing.T) {
	statuses := []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError}

	for _, status := range statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "response-sentinel")
			}))
			defer server.Close()

			client, err := NewClient(server.URL)
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			err = client.Login(context.Background(), "admin@example.test", "login-sentinel")
			if err == nil {
				t.Fatal("Login() succeeded, want an error")
			}
			for _, secret := range []string{"login-sentinel", "response-sentinel"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("login error leaked %q: %v", secret, err)
				}
			}
			if !strings.Contains(err.Error(), strconv.Itoa(status)) {
				t.Fatalf("login error %q does not report status %d", err, status)
			}
		})
	}
}

func TestClientLoginRequiresSessionCookieAndCSRFToken(t *testing.T) {
	cases := []struct {
		name         string
		setCookie    bool
		csrfToken    string
		secureCookie bool
	}{
		{name: "missing cookie", csrfToken: "csrf-sentinel"},
		{name: "missing CSRF token", setCookie: true},
		{name: "secure cookie over HTTP", setCookie: true, csrfToken: "csrf-sentinel", secureCookie: true},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if testCase.setCookie {
					http.SetCookie(w, &http.Cookie{
						Name:     "ephor_session",
						Value:    "session-sentinel",
						Path:     "/",
						HttpOnly: true,
						Secure:   testCase.secureCookie,
						MaxAge:   60,
					})
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"csrf_token":"`+testCase.csrfToken+`"}`)
			}))
			defer server.Close()

			client, err := NewClient(server.URL)
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			if err := client.Login(context.Background(), "admin@example.test", "login-sentinel"); err == nil {
				t.Fatal("Login() succeeded without valid session material, want an error")
			}
			if _, err := client.Do(context.Background(), http.MethodGet, "auth/me", nil); err == nil {
				t.Fatal("Do() succeeded after incomplete login, want an error")
			}
		})
	}
}

func TestClientAcceptsSecureSessionCookieOverHTTPS(t *testing.T) {
	requestReceived := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/login" {
			http.SetCookie(w, &http.Cookie{
				Name:     "ephor_session",
				Value:    "session-sentinel",
				Path:     "/",
				HttpOnly: true,
				Secure:   true,
				MaxAge:   60,
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"csrf_token":"csrf-sentinel"}`)
			return
		}

		cookie, err := r.Cookie("ephor_session")
		if err != nil {
			t.Errorf("read secure session cookie: %v", err)
		}
		cookieValue := ""
		if cookie != nil {
			cookieValue = cookie.Value
		}
		requestReceived <- cookieValue
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	client.httpClient.Transport = server.Client().Transport

	if err := client.Login(context.Background(), "admin@example.test", "login-sentinel"); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	response, err := client.Do(context.Background(), http.MethodGet, "auth/me", nil)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("Do() status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	if got := <-requestReceived; got != "session-sentinel" {
		t.Fatalf("session cookie = %q, want the HTTPS login cookie", got)
	}
}

func TestClientDoRejectsPathsOutsideAPI(t *testing.T) {
	var requestCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestCount.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	client.sessionCookie = "session-sentinel"
	client.csrfToken = "csrf-sentinel"

	paths := []string{
		"/organizations",
		"../auth/logout",
		"organizations/../users",
		"organizations/%2e%2e/users",
		"//other.example/path",
		"https://other.example/path",
		"organizations#fragment",
		`organizations\..\users`,
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			if _, err := client.Do(context.Background(), http.MethodGet, path, nil); err == nil {
				t.Fatalf("Do() accepted unsafe API path %q", path)
			}
		})
	}
	if got := requestCount.Load(); got != 0 {
		t.Fatalf("server received %d requests for unsafe paths, want none", got)
	}
}
