package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

type ClashClient struct {
	baseURL string
	secret  string
	http    *http.Client
}

func NewClashClient(port int, secret string) *ClashClient {
	if port <= 0 {
		port = 9090
	}
	return &ClashClient{
		baseURL: fmt.Sprintf("http://127.0.0.1:%d", port),
		secret:  secret,
		http:    &http.Client{Timeout: 4 * time.Second},
	}
}

func (c *ClashClient) do(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return nil, 0, err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return data, resp.StatusCode, err
}

func (c *ClashClient) SwitchSelector(ctx context.Context, group, target string) error {
	path := "/proxies/" + url.PathEscape(group)
	data, code, err := c.do(ctx, http.MethodPut, path, map[string]string{"name": target})
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("clash api switch %s->%s status %d: %s", group, target, code, string(data))
	}
	return nil
}

func (c *ClashClient) GetProxies(ctx context.Context) (map[string]any, error) {
	data, code, err := c.do(ctx, http.MethodGet, "/proxies", nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("clash api /proxies status %d", code)
	}
	var out map[string]any
	return out, json.Unmarshal(data, &out)
}

func (c *ClashClient) GetConnections(ctx context.Context) (map[string]any, error) {
	data, code, err := c.do(ctx, http.MethodGet, "/connections", nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("clash api /connections status %d", code)
	}
	var out map[string]any
	return out, json.Unmarshal(data, &out)
}

func (c *ClashClient) CloseConnection(ctx context.Context, id string) error {
	_, code, err := c.do(ctx, http.MethodDelete, "/connections/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("close connection status %d", code)
	}
	return nil
}
