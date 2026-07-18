// Package okta implements the Concord Okta collector for protocol v1.
package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

var errMissingCreds = errors.New("OKTA_ORG_URL and OKTA_API_TOKEN are required")

func (c *Collector) Capabilities() plugin.Capabilities {
	return plugin.Capabilities{
		Source:         "okta",
		Version:        "v0.1.0",
		SupportedTypes: []string{"users_mfa", "users_offboarding", "terminated_users", "device_inventory"},
		RequiredEnv:    []string{"OKTA_ORG_URL", "OKTA_API_TOKEN"},
		Permissions:    plugin.Permissions{Network: []string{"*.okta.com"}, Filesystem: "none"},
		DocsURL:        "https://github.com/concord-dev/concord-plugin-okta",
	}
}

// Collector answers Okta user and MFA factor evidence types.
type Collector struct {
	orgURL string
	token  string
	client *http.Client
}

// New returns an Okta collector configured with the given org URL and API token.
func New(orgURL, token string) *Collector {
	return &Collector{
		orgURL: strings.TrimRight(orgURL, "/"),
		token:  token,
		client: &http.Client{Timeout: 60 * time.Second},
	}
}

func (c *Collector) Probe(ctx context.Context) (string, error) {
	if c.orgURL == "" || c.token == "" {
		return "", errMissingCreds
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if _, err := c.get(ctx, "/api/v1/users?limit=1"); err != nil {
		return "", err
	}
	return "org reachable at " + c.orgURL, nil
}

func (c *Collector) Collect(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	if c.orgURL == "" || c.token == "" {
		return nil, errMissingCreds
	}
	switch ref.Type {
	case "users_mfa":
		return c.collectUsers(ref, `status eq "ACTIVE"`)
	case "users_offboarding":
		return c.collectUsers(ref, `status eq "SUSPENDED" or status eq "DEPROVISIONED"`)
	case "terminated_users":
		return c.collectTerminatedUsers(ref)
	case "device_inventory":
		return c.collectDeviceInventory(ref)
	case "":
		return nil, fmt.Errorf("okta collector requires evidence type")
	default:
		return nil, fmt.Errorf("%w: okta collector does not handle type %q", plugin.ErrUnsupportedType, ref.Type)
	}
}

var weakFactorTypes = map[string]bool{
	"sms":               true,
	"call":              true,
	"email":             true,
	"security_question": true,
}

func (c *Collector) collectUsers(ref plugin.EvidenceRef, filter string) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	users, err := c.listUsers(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}

	out := make([]map[string]any, 0, len(users))
	for _, u := range users {
		factors, err := c.listFactors(ctx, u.ID)
		if err != nil {
			return nil, fmt.Errorf("listing factors for %s: %w", u.Profile.Email, err)
		}
		normalized := normalizeFactors(factors)
		out = append(out, map[string]any{
			"id":             u.ID,
			"email":          u.Profile.Email,
			"name":           strings.TrimSpace(u.Profile.FirstName + " " + u.Profile.LastName),
			"login":          u.Profile.Login,
			"status":         u.Status,
			"factors":        normalized,
			"has_strong_mfa": hasStrongMFA(normalized),
		})
	}

	return map[string]any{
		"fetched_at": time.Now().UTC().Format(time.RFC3339),
		"org_url":    c.orgURL,
		"users":      out,
	}, nil
}

func (c *Collector) listUsers(ctx context.Context, filter string) ([]oktaUser, error) {
	path := "/api/v1/users?limit=200&filter=" + url.QueryEscape(filter)
	raw, err := c.get(ctx, path)
	if err != nil {
		return nil, err
	}
	var users []oktaUser
	if err := json.Unmarshal(raw, &users); err != nil {
		return nil, fmt.Errorf("parsing users: %w", err)
	}
	return users, nil
}

func (c *Collector) listFactors(ctx context.Context, userID string) ([]oktaFactor, error) {
	raw, err := c.get(ctx, "/api/v1/users/"+userID+"/factors")
	if err != nil {
		return nil, err
	}
	var factors []oktaFactor
	if err := json.Unmarshal(raw, &factors); err != nil {
		return nil, fmt.Errorf("parsing factors: %w", err)
	}
	return factors, nil
}

func (c *Collector) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.orgURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("building okta request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "SSWS "+c.token)
	req.Header.Set("User-Agent", "concord-collector/0.1")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("performing okta request %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading okta response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("okta %s returned %d: %s", path, resp.StatusCode, string(body))
	}
	return body, nil
}

func normalizeFactors(factors []oktaFactor) []map[string]any {
	out := make([]map[string]any, 0, len(factors))
	for _, f := range factors {
		out = append(out, map[string]any{
			"type":     f.FactorType,
			"provider": f.Provider,
			"status":   f.Status,
		})
	}
	return out
}

func hasStrongMFA(factors []map[string]any) bool {
	for _, f := range factors {
		if s, _ := f["status"].(string); s != "ACTIVE" {
			continue
		}
		t, _ := f["type"].(string)
		if !weakFactorTypes[t] {
			return true
		}
	}
	return false
}

type oktaUser struct {
	ID            string      `json:"id"`
	Status        string      `json:"status"`
	StatusChanged string      `json:"statusChanged"`
	Profile       oktaProfile `json:"profile"`
}

type oktaProfile struct {
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	Email     string `json:"email"`
	Login     string `json:"login"`
}

type oktaFactor struct {
	ID         string `json:"id"`
	FactorType string `json:"factorType"`
	Provider   string `json:"provider"`
	Status     string `json:"status"`
}
