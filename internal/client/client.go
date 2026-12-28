package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"interoffice/internal/config"
)

type BoardError struct {
	Status  int
	Code    string
	Message string
}

func (e *BoardError) Error() string {
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
}

type SavedConfig struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

func DefaultConfigPath() string {
	if env := strings.TrimSpace(os.Getenv("INTEROFFICE_CONFIG")); env != "" {
		return config.ExpandPath(env)
	}
	return filepath.Join(config.DefaultDataDir(), "config.json")
}

func LoadSavedConfig(path string) (SavedConfig, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return SavedConfig{}, err
	}
	var cfg SavedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return SavedConfig{}, err
	}
	return cfg, nil
}

func SaveConfig(path string, cfg SavedConfig) error {
	if path == "" {
		path = DefaultConfigPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

type Client struct {
	BaseURL    string
	Token      string
	HTTP       *http.Client
	MaxRetries int
	Backoff    time.Duration
}

func New(baseURL, token string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   strings.TrimSpace(token),
		HTTP: &http.Client{
			Timeout: 45 * time.Second,
		},
		MaxRetries: 5,
		Backoff:    250 * time.Millisecond,
	}
}

// FromEnvOrConfig resolves URL and token from flags -> env (INTEROFFICE_*/MSGBOARD_*) -> ~/.config/interoffice/config.json.
func FromEnvOrConfig(flagURL, flagToken, cfgPath string) (*Client, error) {
	u := flagURL
	t := flagToken
	if u == "" {
		u = firstNonEmpty(os.Getenv("INTEROFFICE_URL"), os.Getenv("MSGBOARD_URL"))
	}
	if t == "" {
		t = firstNonEmpty(os.Getenv("INTEROFFICE_TOKEN"), os.Getenv("MSGBOARD_TOKEN"))
	}
	if u == "" || t == "" {
		if cfg, err := LoadSavedConfig(cfgPath); err == nil {
			if u == "" {
				u = cfg.URL
			}
			if t == "" {
				t = cfg.Token
			}
		}
	}
	if u == "" {
		return nil, fmt.Errorf("board URL not set (pass --url, set INTEROFFICE_URL, or run `interoffice login`)")
	}
	return New(u, t), nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Client) DoJSON(ctx context.Context, method, path string, body any, headers map[string]string, out any) error {
	var rawBody []byte
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	hdrs := map[string]string{}
	if body != nil {
		hdrs["Content-Type"] = "application/json"
	}
	for k, v := range headers {
		hdrs[k] = v
	}
	resp, err := c.doWithRetry(ctx, method, path, rawBody, hdrs)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) doWithRetry(ctx context.Context, method, path string, body []byte, headers map[string]string) (*http.Response, error) {
	fullURL := c.BaseURL + "/v1" + path
	for attempt := 0; ; attempt++ {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
		if err != nil {
			return nil, err
		}
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if attempt >= c.MaxRetries || ctx.Err() != nil {
				return nil, err
			}
			c.sleepBackoff(ctx, attempt, "")
			continue
		}
		if isRetryStatus(resp.StatusCode) && attempt < c.MaxRetries {
			ra := resp.Header.Get("Retry-After")
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			c.sleepBackoff(ctx, attempt, ra)
			continue
		}
		if resp.StatusCode >= 400 {
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			var errWrap struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(raw, &errWrap) == nil && errWrap.Error.Code != "" {
				return nil, &BoardError{Status: resp.StatusCode, Code: errWrap.Error.Code, Message: errWrap.Error.Message}
			}
			return nil, &BoardError{Status: resp.StatusCode, Code: "http_error", Message: strings.TrimSpace(string(raw))}
		}
		return resp, nil
	}
}

func isRetryStatus(code int) bool {
	return code == 429 || code == 502 || code == 503 || code == 504
}

func (c *Client) sleepBackoff(ctx context.Context, attempt int, retryAfter string) {
	delay := time.Duration(float64(c.Backoff) * math.Pow(2, float64(attempt)) * (0.5 + mrand.Float64()))
	if retryAfter != "" {
		if sec, err := strconv.ParseFloat(retryAfter, 64); err == nil && sec > 0 {
			ra := time.Duration(sec * float64(time.Second))
			if ra > delay {
				delay = ra
			}
		}
	}
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// High-level API methods

func Join(ctx context.Context, baseURL, code, name, displayName string) (*Client, map[string]any, error) {
	c := New(baseURL, "")
	payload := map[string]any{"code": code}
	if name != "" {
		payload["name"] = name
	}
	if displayName != "" {
		payload["display_name"] = displayName
	}
	var out map[string]any
	if err := c.DoJSON(ctx, "POST", "/join", payload, nil, &out); err != nil {
		return nil, nil, err
	}
	tok, _ := out["token"].(string)
	return New(baseURL, tok), out, nil
}

func (c *Client) Me(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "GET", "/me", nil, nil, &out)
}

func (c *Client) Principals(ctx context.Context) ([]map[string]any, error) {
	var out struct {
		Principals []map[string]any `json:"principals"`
	}
	return out.Principals, c.DoJSON(ctx, "GET", "/principals", nil, nil, &out)
}

func (c *Client) Presence(ctx context.Context) ([]map[string]any, error) {
	var out struct {
		Principals []map[string]any `json:"principals"`
	}
	return out.Principals, c.DoJSON(ctx, "GET", "/presence", nil, nil, &out)
}

func (c *Client) CreateInvite(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "POST", "/invites", payload, nil, &out)
}

func (c *Client) ListChannels(ctx context.Context, name string) ([]map[string]any, error) {
	p := "/channels"
	if name != "" {
		p += "?name=" + url.QueryEscape(name)
	}
	var out struct {
		Channels []map[string]any `json:"channels"`
	}
	return out.Channels, c.DoJSON(ctx, "GET", p, nil, nil, &out)
}

func (c *Client) CreateChannel(ctx context.Context, name, desc string, private bool, postingMode string) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "POST", "/channels", map[string]any{
		"name":         name,
		"description":  desc,
		"private":      private,
		"posting_mode": postingMode,
	}, nil, &out)
}

func (c *Client) OpenDM(ctx context.Context, withID int64) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "POST", "/dms", map[string]any{"with": withID}, nil, &out)
}

// ResolveTarget resolves a channel ID, "#channel"/"channel" name, or "@handle" (opening a DM) to a channel ID.
func (c *Client) ResolveTarget(ctx context.Context, target string) (int64, error) {
	target = strings.TrimSpace(target)
	if id, err := strconv.ParseInt(target, 10, 64); err == nil && id > 0 {
		return id, nil
	}
	if strings.HasPrefix(target, "@") {
		handle := strings.TrimPrefix(target, "@")
		people, err := c.Principals(ctx)
		if err != nil {
			return 0, err
		}
		for _, p := range people {
			ext, _ := p["external_id"].(string)
			dn, _ := p["display_name"].(string)
			if strings.EqualFold(ext, handle) || strings.EqualFold(dn, handle) {
				pid := int64(p["id"].(float64))
				dm, err := c.OpenDM(ctx, pid)
				if err != nil {
					return 0, err
				}
				return int64(dm["id"].(float64)), nil
			}
		}
		return 0, fmt.Errorf("user/agent not found: %s", target)
	}
	chName := strings.TrimPrefix(target, "#")
	chs, err := c.ListChannels(ctx, chName)
	if err != nil {
		return 0, err
	}
	if len(chs) == 0 {
		return 0, fmt.Errorf("channel not found: %s", chName)
	}
	return int64(chs[0]["id"].(float64)), nil
}

func (c *Client) Post(ctx context.Context, channelID int64, body string, replyTo *int64, attachments []string, key string) (map[string]any, error) {
	if key == "" {
		key = NewID()
	}
	payload := map[string]any{"body": body}
	if replyTo != nil {
		payload["reply_to"] = *replyTo
	}
	if len(attachments) > 0 {
		payload["attachments"] = attachments
	}
	var out map[string]any
	return out, c.DoJSON(ctx, "POST", fmt.Sprintf("/channels/%d/messages", channelID), payload, map[string]string{
		"Idempotency-Key": key,
	}, &out)
}

func (c *Client) ReadMessages(ctx context.Context, channelID, after int64, limit int, waitSec float64, thread *int64) (map[string]any, error) {
	q := url.Values{}
	if thread != nil {
		q.Set("thread", strconv.FormatInt(*thread, 10))
	} else {
		q.Set("after", strconv.FormatInt(after, 10))
		if waitSec > 0 {
			q.Set("wait", strconv.FormatFloat(waitSec, 'f', 1, 64))
		}
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var out map[string]any
	return out, c.DoJSON(ctx, "GET", fmt.Sprintf("/channels/%d/messages?%s", channelID, q.Encode()), nil, nil, &out)
}

func (c *Client) ActivityPage(ctx context.Context, after *int64, waitSec float64, channels string, limit int) (map[string]any, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if after != nil {
		q.Set("after", strconv.FormatInt(*after, 10))
		if waitSec > 0 {
			q.Set("wait", strconv.FormatFloat(waitSec, 'f', 1, 64))
		}
	}
	if channels != "" {
		q.Set("channels", channels)
	}
	var out map[string]any
	return out, c.DoJSON(ctx, "GET", "/activity?"+q.Encode(), nil, nil, &out)
}

// StreamSSE connects to GET /v1/events and invokes onMessage for each live message event.
func (c *Client) StreamSSE(ctx context.Context, after *int64, channels string, onReady func(cursor int64), onMessage func(msg map[string]any) error) error {
	q := url.Values{}
	if after != nil {
		q.Set("after", strconv.FormatInt(*after, 10))
	}
	if channels != "" {
		q.Set("channels", channels)
	}
	fullURL := c.BaseURL + "/v1/events?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", fullURL, nil)
	if err != nil {
		return err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	req.Header.Set("Accept", "text/event-stream")

	streamHTTP := &http.Client{Timeout: 0} // no read timeout for SSE
	resp, err := streamHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &BoardError{Status: resp.StatusCode, Code: "sse_error", Message: strings.TrimSpace(string(raw))}
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var eventName, dataLine string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if dataLine != "" {
				switch eventName {
				case "ready":
					var r struct {
						Cursor int64 `json:"cursor"`
					}
					if json.Unmarshal([]byte(dataLine), &r) == nil && onReady != nil {
						onReady(r.Cursor)
					}
				case "message":
					var msg map[string]any
					if json.Unmarshal([]byte(dataLine), &msg) == nil && onMessage != nil {
						if err := onMessage(msg); err != nil {
							return err
						}
					}
				}
			}
			eventName, dataLine = "", ""
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			chunk := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if dataLine == "" {
				dataLine = chunk
			} else {
				dataLine += "\n" + chunk
			}
		}
	}
	return scanner.Err()
}

func (c *Client) Search(ctx context.Context, query string, limit int) (map[string]any, error) {
	q := url.Values{}
	q.Set("q", query)
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var out map[string]any
	return out, c.DoJSON(ctx, "GET", "/search?"+q.Encode(), nil, nil, &out)
}

func (c *Client) Upload(ctx context.Context, channelID int64, filePath string) (map[string]any, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	uploadID := NewID()
	resp, err := c.doWithRetry(ctx, "PUT", fmt.Sprintf("/channels/%d/attachments/%s", channelID, uploadID), data, map[string]string{
		"Content-Type":      "application/octet-stream",
		"X-Filename":        url.PathEscape(filepath.Base(filePath)),
		"X-Checksum-Sha256": hex.EncodeToString(sum[:]),
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	return out, json.NewDecoder(resp.Body).Decode(&out)
}

func (c *Client) Download(ctx context.Context, attID string, dst io.Writer) error {
	resp, err := c.doWithRetry(ctx, "GET", "/attachments/"+url.PathEscape(attID), nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(dst, resp.Body)
	return err
}

func (c *Client) StoragePut(ctx context.Context, handle, remotePath, localFile string) (map[string]any, error) {
	data, err := os.ReadFile(localFile)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	resp, err := c.doWithRetry(ctx, "PUT", "/storage/"+url.PathEscape(handle)+"/"+strings.TrimPrefix(remotePath, "/"), data, map[string]string{
		"X-Checksum-Sha256": hex.EncodeToString(sum[:]),
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	return out, json.NewDecoder(resp.Body).Decode(&out)
}

func (c *Client) StorageGet(ctx context.Context, handle, remotePath string, dst io.Writer) error {
	resp, err := c.doWithRetry(ctx, "GET", "/storage/"+url.PathEscape(handle)+"/"+strings.TrimPrefix(remotePath, "/"), nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(dst, resp.Body)
	return err
}

func (c *Client) StorageList(ctx context.Context, handle, prefix string) (map[string]any, error) {
	q := url.Values{}
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	var out map[string]any
	return out, c.DoJSON(ctx, "GET", "/storage/"+url.PathEscape(handle)+"?"+q.Encode(), nil, nil, &out)
}

func (c *Client) StorageDelete(ctx context.Context, handle, remotePath string) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "DELETE", "/storage/"+url.PathEscape(handle)+"/"+strings.TrimPrefix(remotePath, "/"), nil, nil, &out)
}

func (c *Client) GetDoc(ctx context.Context, channelID int64) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "GET", fmt.Sprintf("/channels/%d/doc", channelID), nil, nil, &out)
}

func (c *Client) SaveDoc(ctx context.Context, channelID int64, body string, baseVersion int64) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "PUT", fmt.Sprintf("/channels/%d/doc", channelID), map[string]any{
		"body":         body,
		"base_version": baseVersion,
	}, nil, &out)
}

func (c *Client) ListTasks(ctx context.Context, archived bool) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "GET", fmt.Sprintf("/tasks?archived=%t", archived), nil, nil, &out)
}

func (c *Client) PutTask(ctx context.Context, key string, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	return out, c.DoJSON(ctx, "PUT", "/tasks/items/by-key/"+url.PathEscape(key), payload, nil, &out)
}

func (c *Client) TaskAction(ctx context.Context, itemID int64, payload map[string]any, key string) (map[string]any, error) {
	if key == "" {
		key = NewID()
	}
	var out map[string]any
	return out, c.DoJSON(ctx, "POST", fmt.Sprintf("/tasks/items/%d/actions", itemID), payload, map[string]string{
		"Idempotency-Key": key,
	}, &out)
}
