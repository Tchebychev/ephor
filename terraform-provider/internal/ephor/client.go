package ephor

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const requestTimeout = 30 * time.Second

var errRedirectNotAllowed = errors.New("Ephor endpoint returned a redirect")

type Client struct {
	baseURL       *url.URL
	httpClient    *http.Client
	mu            sync.RWMutex
	sessionCookie string
	csrfToken     string
}

func NewClient(endpoint string) (*Client, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil, errors.New("Ephor endpoint is required")
	}

	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, errors.New("Ephor endpoint must be a valid absolute URL")
	}
	if !parsed.IsAbs() || parsed.Opaque != "" || parsed.Hostname() == "" {
		return nil, errors.New("Ephor endpoint must be a valid absolute URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(endpoint, "#") {
		return nil, errors.New("Ephor endpoint must not contain user info, a query, or a fragment")
	}

	parsed.Scheme = strings.ToLower(parsed.Scheme)
	switch parsed.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(parsed.Hostname()) {
			return nil, errors.New("Ephor endpoint must use HTTPS unless it is loopback")
		}
	default:
		return nil, errors.New("Ephor endpoint must use HTTP or HTTPS")
	}

	return &Client{
		baseURL: parsed,
		httpClient: &http.Client{
			Timeout: requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errRedirectNotAllowed
			},
		},
	}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
