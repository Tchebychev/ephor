package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/tchebychev/ephor/terraform-provider/internal/ephor"
)

func TestEphorProvider_Metadata(t *testing.T) {
	instance := New("test")()
	var response provider.MetadataResponse

	instance.Metadata(context.Background(), provider.MetadataRequest{}, &response)

	if response.TypeName != "ephor" {
		t.Fatalf("provider type name = %q, want %q", response.TypeName, "ephor")
	}
	if response.Version != "test" {
		t.Fatalf("provider version = %q, want %q", response.Version, "test")
	}
}

func TestEphorProvider_ExposesEndpointConfiguration(t *testing.T) {
	instance := New("test")()
	var response provider.SchemaResponse

	instance.Schema(context.Background(), provider.SchemaRequest{}, &response)

	if _, ok := response.Schema.Attributes["endpoint"]; !ok {
		t.Fatal("provider schema is missing the endpoint attribute")
	}
	if len(response.Schema.Attributes) != 1 {
		t.Fatalf("provider schema has %d attributes, want endpoint only", len(response.Schema.Attributes))
	}
}

func TestEphorProvider_RegistersNoResourcesOrDataSources(t *testing.T) {
	instance := New("test")()
	ctx := context.Background()

	if resources := instance.Resources(ctx); len(resources) != 0 {
		t.Fatalf("provider registered %d resources, want none", len(resources))
	}
	if dataSources := instance.DataSources(ctx); len(dataSources) != 0 {
		t.Fatalf("provider registered %d data sources, want none", len(dataSources))
	}
}

func TestEphorProvider_ConfigureUsesExplicitEndpointAndEnvironmentCredentials(t *testing.T) {
	t.Setenv("EPHOR_ENDPOINT", "http://untrusted.invalid")
	t.Setenv("EPHOR_EMAIL", "admin@example.test")
	t.Setenv("EPHOR_PASSWORD", "login-sentinel")
	server, logins, meCookies, _ := newProviderTestServer(t, http.StatusOK)
	defer server.Close()

	instance := New("test")()
	request := newConfigureRequest(t, instance, types.StringValue(server.URL))
	var response provider.ConfigureResponse

	instance.Configure(context.Background(), request, &response)

	if response.Diagnostics.HasError() {
		t.Fatalf("Configure() diagnostics: %s", diagnosticsText(response.Diagnostics))
	}
	client, ok := response.ResourceData.(*ephor.Client)
	if !ok {
		t.Fatalf("ResourceData type = %T, want *ephor.Client", response.ResourceData)
	}
	if response.DataSourceData != client {
		t.Fatalf("DataSourceData = %T, want the same Ephor client", response.DataSourceData)
	}

	if got := <-logins; got.Email != "admin@example.test" || got.Password != "login-sentinel" {
		t.Fatalf("login payload = %#v, want credentials from the environment", got)
	}
	result, err := client.Do(context.Background(), http.MethodGet, "auth/me", nil)
	if err != nil {
		t.Fatalf("client.Do() error = %v", err)
	}
	defer result.Body.Close()
	if got := <-meCookies; got != "session-sentinel" {
		t.Fatalf("session cookie = %q, want the login session", got)
	}
}

func TestEphorProvider_ConfigureUsesEndpointEnvironmentFallback(t *testing.T) {
	t.Setenv("EPHOR_ENDPOINT", "")
	t.Setenv("EPHOR_EMAIL", "admin@example.test")
	t.Setenv("EPHOR_PASSWORD", "login-sentinel")
	server, logins, _, _ := newProviderTestServer(t, http.StatusOK)
	defer server.Close()
	t.Setenv("EPHOR_ENDPOINT", server.URL)

	instance := New("test")()
	request := newConfigureRequest(t, instance, types.StringNull())
	var response provider.ConfigureResponse

	instance.Configure(context.Background(), request, &response)

	if response.Diagnostics.HasError() {
		t.Fatalf("Configure() diagnostics: %s", diagnosticsText(response.Diagnostics))
	}
	var got testLoginRequest
	select {
	case got = <-logins:
	case <-time.After(time.Second):
		t.Fatal("provider did not send a login request")
	}
	if got.Email != "admin@example.test" || got.Password != "login-sentinel" {
		t.Fatalf("login payload = %#v, want credentials from the environment", got)
	}
}

func TestEphorProvider_ConfigureRejectsMissingCredentialsBeforeNetwork(t *testing.T) {
	t.Setenv("EPHOR_ENDPOINT", "")
	t.Setenv("EPHOR_EMAIL", "email-sentinel")
	t.Setenv("EPHOR_PASSWORD", "")
	server, _, _, requests := newProviderTestServer(t, http.StatusOK)
	defer server.Close()

	instance := New("test")()
	request := newConfigureRequest(t, instance, types.StringValue(server.URL))
	var response provider.ConfigureResponse

	instance.Configure(context.Background(), request, &response)

	if !response.Diagnostics.HasError() {
		t.Fatal("Configure() succeeded with a missing password, want diagnostics")
	}
	if got := diagnosticsText(response.Diagnostics); strings.Contains(got, "email-sentinel") || strings.Contains(got, "password-sentinel") {
		t.Fatalf("configuration diagnostics leaked a credential: %s", got)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("server received %d requests with missing credentials, want none", got)
	}
}

func TestEphorProvider_ConfigureRequiresEndpointAndDoesNotFallbackFromEmptyAttribute(t *testing.T) {
	cases := []struct {
		name                string
		endpoint            types.String
		useServerAsFallback bool
	}{
		{name: "missing endpoint", endpoint: types.StringNull()},
		{name: "empty attribute takes precedence", endpoint: types.StringValue(""), useServerAsFallback: true},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv("EPHOR_EMAIL", "admin@example.test")
			t.Setenv("EPHOR_PASSWORD", "login-sentinel")
			server, _, _, requests := newProviderTestServer(t, http.StatusOK)
			defer server.Close()
			if testCase.useServerAsFallback {
				t.Setenv("EPHOR_ENDPOINT", server.URL)
			} else {
				t.Setenv("EPHOR_ENDPOINT", "")
			}

			instance := New("test")()
			request := newConfigureRequest(t, instance, testCase.endpoint)
			var response provider.ConfigureResponse
			instance.Configure(context.Background(), request, &response)

			if !response.Diagnostics.HasError() {
				t.Fatal("Configure() succeeded without an explicit or environment endpoint")
			}
			if testCase.name == "missing endpoint" && !strings.Contains(diagnosticsText(response.Diagnostics), "EPHOR_ENDPOINT") {
				t.Fatalf("missing endpoint diagnostic does not explain the environment fallback: %s", diagnosticsText(response.Diagnostics))
			}
			if got := requests.Load(); got != 0 {
				t.Fatalf("server received %d requests without a usable endpoint, want none", got)
			}
		})
	}
}

func TestEphorProvider_ConfigureRejectsUnknownEndpointWithoutEnvironmentFallback(t *testing.T) {
	t.Setenv("EPHOR_ENDPOINT", "http://untrusted.invalid")
	t.Setenv("EPHOR_EMAIL", "admin@example.test")
	t.Setenv("EPHOR_PASSWORD", "login-sentinel")
	server, _, _, requests := newProviderTestServer(t, http.StatusOK)
	defer server.Close()

	instance := New("test")()
	request := newConfigureRequest(t, instance, types.StringUnknown())
	var response provider.ConfigureResponse

	instance.Configure(context.Background(), request, &response)

	if !response.Diagnostics.HasError() {
		t.Fatal("Configure() accepted an unknown endpoint, want diagnostics")
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("server received %d requests with an unknown endpoint, want none", got)
	}
}

func TestEphorProvider_ConfigureSanitizesAuthenticationFailure(t *testing.T) {
	t.Setenv("EPHOR_ENDPOINT", "")
	t.Setenv("EPHOR_EMAIL", "admin@example.test")
	t.Setenv("EPHOR_PASSWORD", "login-sentinel")
	server, _, _, requests := newProviderTestServer(t, http.StatusUnauthorized)
	defer server.Close()
	t.Setenv("EPHOR_ENDPOINT", server.URL)

	instance := New("test")()
	request := newConfigureRequest(t, instance, types.StringNull())
	var response provider.ConfigureResponse

	instance.Configure(context.Background(), request, &response)

	if !response.Diagnostics.HasError() {
		t.Fatal("Configure() succeeded after an unauthorized login, want diagnostics")
	}
	diagnostics := diagnosticsText(response.Diagnostics)
	for _, secret := range []string{"login-sentinel", "response-sentinel"} {
		if strings.Contains(diagnostics, secret) {
			t.Fatalf("configuration diagnostics leaked %q: %s", secret, diagnostics)
		}
	}
	if !strings.Contains(diagnostics, "401") {
		t.Fatalf("diagnostics %q do not report the HTTP status", diagnostics)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("server received %d requests, want one login attempt", got)
	}
}

type testLoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func newProviderTestServer(t *testing.T, loginStatus int) (*httptest.Server, <-chan testLoginRequest, <-chan string, *atomic.Int32) {
	t.Helper()

	loginRequests := make(chan testLoginRequest, 1)
	meCookies := make(chan string, 1)
	requests := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/api/v1/auth/login":
			var payload testLoginRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode login request: %v", err)
			}
			loginRequests <- payload
			if loginStatus != http.StatusOK {
				w.WriteHeader(loginStatus)
				_, _ = io.WriteString(w, "response-sentinel")
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     "ephor_session",
				Value:    "session-sentinel",
				Path:     "/",
				HttpOnly: true,
				MaxAge:   60,
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"csrf_token":"csrf-sentinel"}`)
		case "/api/v1/auth/me":
			cookie, err := r.Cookie("ephor_session")
			if err != nil {
				t.Errorf("read session cookie: %v", err)
			}
			cookieValue := ""
			if cookie != nil {
				cookieValue = cookie.Value
			}
			meCookies <- cookieValue
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	return server, loginRequests, meCookies, requests
}

func newConfigureRequest(t *testing.T, instance provider.Provider, endpoint types.String) provider.ConfigureRequest {
	t.Helper()
	ctx := context.Background()

	var schemaResponse provider.SchemaResponse
	instance.Schema(ctx, provider.SchemaRequest{}, &schemaResponse)
	if schemaResponse.Diagnostics.HasError() {
		t.Fatalf("provider schema diagnostics: %s", diagnosticsText(schemaResponse.Diagnostics))
	}

	configObject, diagnostics := types.ObjectValue(
		map[string]attr.Type{"endpoint": types.StringType},
		map[string]attr.Value{"endpoint": endpoint},
	)
	if diagnostics.HasError() {
		t.Fatalf("test provider config diagnostics: %s", diagnosticsText(diagnostics))
	}
	raw, err := configObject.ToTerraformValue(ctx)
	if err != nil {
		t.Fatalf("convert test provider config: %v", err)
	}

	return provider.ConfigureRequest{
		Config: tfsdk.Config{
			Raw:    raw,
			Schema: schemaResponse.Schema,
		},
	}
}

func diagnosticsText(diagnostics diag.Diagnostics) string {
	var builder strings.Builder
	for _, diagnostic := range diagnostics {
		builder.WriteString(diagnostic.Summary())
		builder.WriteString(": ")
		builder.WriteString(diagnostic.Detail())
		builder.WriteString("\n")
	}
	return builder.String()
}
