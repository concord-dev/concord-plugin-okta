package okta_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"

	"github.com/concord-dev/concord-plugin-okta/internal/okta"
)

// oktaStub routes the Okta REST paths the collectors call to canned JSON.
func oktaStub(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/appLinks"):
			_, _ = w.Write([]byte(`[{"label":"Salesforce"},{"label":"AWS SSO"}]`))
		case strings.HasSuffix(p, "/roles"):
			_, _ = w.Write([]byte(`[]`))
		case strings.HasPrefix(p, "/api/v1/users"):
			_, _ = w.Write([]byte(`[
				{"id":"u1","status":"DEPROVISIONED","statusChanged":"2026-06-05T15:00:00.000Z",
				 "profile":{"email":"former@acme.gov","firstName":"F","lastName":"E","login":"former@acme.gov"}}
			]`))
		case strings.HasPrefix(p, "/api/v1/devices"):
			_, _ = w.Write([]byte(`[
				{"id":"guo1","status":"ACTIVE","profile":{"displayName":"MBP-ENG-014","platform":"MACOS","osVersion":"14.5","diskEncryptionType":"ALL_INTERNAL_VOLUMES","managed":true}},
				{"id":"guo2","status":"ACTIVE","profile":{"displayName":"KIOSK-1","platform":"IOS","osVersion":"17.0","diskEncryptionType":"NONE","managed":false}}
			]`))
		default:
			http.Error(w, "unexpected path "+p, http.StatusNotFound)
		}
	}))
}

func TestCollectTerminatedUsers(t *testing.T) {
	srv := oktaStub(t)
	defer srv.Close()
	c := okta.New(srv.URL, "token")

	out, err := c.Collect(context.Background(), plugin.EvidenceRef{Type: "terminated_users"})
	require.NoError(t, err)
	m := out.(map[string]any)

	users := m["users"].([]map[string]any)
	require.Len(t, users, 1)
	u := users[0]
	assert.Equal(t, "former@acme.gov", u["email"])
	assert.Equal(t, "2026-06-05T15:00:00.000Z", u["terminated_at"])
	assert.Equal(t, false, u["has_active_session"])
	assert.Equal(t, []string{"Salesforce", "AWS SSO"}, u["active_application_assignments"])
	assert.Equal(t, []string{}, u["admin_role_memberships"])
}

func TestCollectDeviceInventory(t *testing.T) {
	srv := oktaStub(t)
	defer srv.Close()
	c := okta.New(srv.URL, "token")

	out, err := c.Collect(context.Background(), plugin.EvidenceRef{Type: "device_inventory"})
	require.NoError(t, err)
	m := out.(map[string]any)

	devices := m["devices"].([]map[string]any)
	require.Len(t, devices, 2)

	enc := devices[0]
	assert.Equal(t, "MBP-ENG-014", enc["id"])
	assert.Equal(t, "MACOS 14.5", enc["os"])
	assert.Equal(t, true, enc["disk_encryption"])
	assert.Equal(t, true, enc["mdm_enrolled"])
	assert.Equal(t, true, enc["accesses_ephi"], "every registered device is treated as in-scope")

	kiosk := devices[1]
	assert.Equal(t, false, kiosk["disk_encryption"], "diskEncryptionType NONE is unencrypted")
	assert.Equal(t, false, kiosk["mdm_enrolled"])
}
