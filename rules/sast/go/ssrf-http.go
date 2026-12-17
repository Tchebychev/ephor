package ssrfdemo

import "net/http"

func fetchUnsafe(userURL string) (*http.Response, error) {
	// ruleid: sast.go.ssrf-http
	return http.Get(userURL)
}

func requestUnsafe(userURL string) (*http.Request, error) {
	// ruleid: sast.go.ssrf-http
	return http.NewRequest(http.MethodGet, userURL, nil)
}

func fetchSafe() (*http.Response, error) {
	// ok: sast.go.ssrf-http
	return http.Get("https://api.example.com/health")
}

func requestSafe() (*http.Request, error) {
	// ok: sast.go.ssrf-http
	return http.NewRequest(http.MethodGet, "https://api.example.com/status", nil)
}
