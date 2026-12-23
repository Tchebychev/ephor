package ephor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const sessionCookieName = "ephor_session"

var (
	errNotAuthenticated = errors.New("Ephor API client is not authenticated")
	errInvalidAPIPath   = errors.New("Ephor API path must be relative to the API root")
	errInvalidMethod    = errors.New("unsupported Ephor API method")
	errRequestFailed    = errors.New("Ephor request failed")
	errRequestTimedOut  = errors.New("Ephor request timed out")
)

func (c *Client) Login(ctx context.Context, email, password string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.sessionCookie = ""
	c.csrfToken = ""

	if email == "" || password == "" {
		return errors.New("Ephor email and password are required")
	}

	body, err := json.Marshal(struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}{
		Email:    email,
		Password: password,
	})
	if err != nil {
		return errors.New("could not encode Ephor login request")
	}

	request, err := c.newRequest(ctx, http.MethodPost, "auth/login", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")

	response, err := c.send(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Ephor login failed with HTTP status %d", response.StatusCode)
	}

	var loginResponse struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&loginResponse); err != nil {
		return errors.New("Ephor login response was invalid")
	}
	if strings.TrimSpace(loginResponse.CSRFToken) == "" {
		return errors.New("Ephor login response did not contain a CSRF token")
	}

	cookie, err := sessionCookie(response.Cookies())
	if err != nil {
		return err
	}
	if cookie.Secure && c.baseURL.Scheme != "https" {
		return errors.New("Ephor returned a Secure session cookie over an insecure endpoint")
	}

	c.sessionCookie = cookie.Value
	c.csrfToken = loginResponse.CSRFToken
	return nil
}

func (c *Client) Do(ctx context.Context, method, apiPath string, body io.Reader) (*http.Response, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.sessionCookie == "" || c.csrfToken == "" {
		return nil, errNotAuthenticated
	}

	request, err := c.newRequest(ctx, method, apiPath, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: c.sessionCookie})

	if isMutatingMethod(method) {
		request.Header.Set("Origin", c.origin())
		request.Header.Set("X-CSRF-Token", c.csrfToken)
	}

	return c.send(request)
}

func (c *Client) newRequest(ctx context.Context, method, apiPath string, body io.Reader) (*http.Request, error) {
	if !isSupportedMethod(method) {
		return nil, errInvalidMethod
	}
	if apiPath == "" || strings.HasPrefix(apiPath, "/") || strings.Contains(apiPath, "\\") {
		return nil, errInvalidAPIPath
	}

	relative, err := url.Parse(apiPath)
	if err != nil ||
		relative.IsAbs() ||
		relative.Opaque != "" ||
		relative.Host != "" ||
		relative.User != nil ||
		relative.Path == "" ||
		strings.HasPrefix(relative.Path, "/") ||
		relative.Fragment != "" ||
		relative.RawFragment != "" ||
		strings.Contains(apiPath, "#") {
		return nil, errInvalidAPIPath
	}
	for _, segment := range strings.Split(relative.Path, "/") {
		if segment == "." || segment == ".." {
			return nil, errInvalidAPIPath
		}
	}

	target := c.baseURL.JoinPath("api", "v1", relative.EscapedPath())
	target.RawQuery = relative.RawQuery
	target.ForceQuery = relative.ForceQuery

	request, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, errInvalidAPIPath
	}
	return request, nil
}

func (c *Client) send(request *http.Request) (*http.Response, error) {
	response, err := c.httpClient.Do(request)
	if err == nil {
		return response, nil
	}
	if response != nil && response.Body != nil {
		response.Body.Close()
	}
	if errors.Is(err, errRedirectNotAllowed) {
		return nil, errRedirectNotAllowed
	}
	if requestErr := request.Context().Err(); requestErr != nil {
		return nil, requestErr
	}

	var networkErr net.Error
	if errors.As(err, &networkErr) && networkErr.Timeout() {
		return nil, errRequestTimedOut
	}
	var requestError *url.Error
	if errors.As(err, &requestError) && requestError.Err != nil {
		return nil, fmt.Errorf("Ephor request failed: %w", requestError.Err)
	}
	return nil, errRequestFailed
}

func sessionCookie(cookies []*http.Cookie) (*http.Cookie, error) {
	var found *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name != sessionCookieName {
			continue
		}
		if found != nil {
			return nil, errors.New("Ephor login response contained multiple session cookies")
		}
		found = cookie
	}
	if found == nil || found.Value == "" {
		return nil, errors.New("Ephor login response did not contain a session cookie")
	}
	if !found.HttpOnly || found.Path != "/" || found.Domain != "" {
		return nil, errors.New("Ephor login response contained an invalid session cookie")
	}
	return found, nil
}

func (c *Client) origin() string {
	return c.baseURL.Scheme + "://" + c.baseURL.Host
}

func isSupportedMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}
