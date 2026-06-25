package proxy

import (
	"net/http"
	"strings"
	"time"
)

type HTTPHealthTester struct {
	client *http.Client
}

func NewHTTPHealthTester() *HTTPHealthTester {
	return &HTTPHealthTester{
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func buildModelsURL(baseURL string) string {
	baseURL = strings.TrimSuffix(baseURL, "/")
	if strings.HasSuffix(baseURL, "/v1") || strings.HasSuffix(baseURL, "/v1/") {
		return baseURL + "/models"
	}
	return baseURL + "/v1/models"
}

func (h *HTTPHealthTester) TestHealth(baseURL string) (bool, time.Duration, error) {
	if baseURL == "" {
		return false, 0, nil
	}

	url := buildModelsURL(baseURL)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return false, 0, err
	}

	start := time.Now()
	resp, err := h.client.Do(req)
	latency := time.Since(start)

	if err != nil {
		return false, latency, err
	}
	defer resp.Body.Close()

	return resp.StatusCode >= 200 && resp.StatusCode < 400, latency, nil
}

func (h *HTTPHealthTester) TestHealthWithAuth(baseURL, apiKey string) (bool, time.Duration, error) {
	if baseURL == "" {
		return false, 0, nil
	}

	url := buildModelsURL(baseURL)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return false, 0, err
	}

	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	start := time.Now()
	resp, err := h.client.Do(req)
	latency := time.Since(start)

	if err != nil {
		return false, latency, err
	}
	defer resp.Body.Close()

	return resp.StatusCode >= 200 && resp.StatusCode < 400, latency, nil
}
