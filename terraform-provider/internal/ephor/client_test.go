package ephor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewClientAcceptsHTTPSAndLoopbackHTTP(t *testing.T) {
	endpoints := []string{
		"https://ephor.example.com",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	}

	for _, endpoint := range endpoints {
		t.Run(endpoint, func(t *testing.T) {
			if _, err := NewClient(endpoint); err != nil {
				t.Fatalf("NewClient(%q) error = %v", endpoint, err)
			}
		})
	}
}

func TestNewClientRejectsUnsafeEndpointsWithoutEchoingInput(t *testing.T) {
	endpoints := []string{
		"",
		"ephor.example.com",
		"ftp://ephor.example.com",
		"https:///api",
		"http://ephor.example.com",
		"https://credential-sentinel:credential-sentinel@ephor.example.com",
		"https://ephor.example.com?token=credential-sentinel",
		"https://ephor.example.com#credential-sentinel",
		"https://ephor.example.com:invalid",
	}

	for _, endpoint := range endpoints {
		t.Run(endpoint, func(t *testing.T) {
			_, err := NewClient(endpoint)
			if err == nil {
				t.Fatalf("NewClient(%q) succeeded, want an error", endpoint)
			}
			if strings.Contains(err.Error(), "credential-sentinel") {
				t.Fatalf("endpoint value leaked in error: %v", err)
			}
		})
	}
}

func TestClientRejectsRedirectsWithoutForwardingRequest(t *testing.T) {
	var targetRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	client, err := NewClient(source.URL)
	if err != nil {
		t.Fatalf("NewClient(%q) error = %v", source.URL, err)
	}

	request, err := http.NewRequest(http.MethodPost, source.URL, strings.NewReader("credential-sentinel"))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	response, err := client.httpClient.Do(request)
	if response != nil {
		defer response.Body.Close()
	}
	if err == nil {
		t.Fatal("redirect request succeeded, want it to be rejected")
	}
	if strings.Contains(err.Error(), "credential-sentinel") {
		t.Fatalf("request body leaked in redirect error: %v", err)
	}
	if got := targetRequests.Load(); got != 0 {
		t.Fatalf("redirect target received %d requests, want none", got)
	}
}

func TestClientAppliesBoundedRequestTimeout(t *testing.T) {
	client, err := NewClient("https://ephor.example.com")
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	client.httpClient.Transport = roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		deadline, ok := request.Context().Deadline()
		if !ok {
			return nil, errors.New("request has no deadline")
		}
		if remaining := time.Until(deadline); remaining <= 0 || remaining > 30*time.Second {
			return nil, errors.New("request deadline is outside the configured limit")
		}

		return &http.Response{
			StatusCode: http.StatusNoContent,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    request,
		}, nil
	})

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://ephor.example.com", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext() error = %v", err)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close()
}

func TestClientHonorsRequestContextCancellation(t *testing.T) {
	requestStarted := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		close(requestStarted)
		<-request.Context().Done()
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatalf("NewClient(%q) error = %v", server.URL, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext() error = %v", err)
	}

	result := make(chan error, 1)
	go func() {
		response, requestErr := client.httpClient.Do(request)
		if response != nil {
			response.Body.Close()
		}
		result <- requestErr
	}()

	<-requestStarted
	cancel()

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("request error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("request did not stop after its context was canceled")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
