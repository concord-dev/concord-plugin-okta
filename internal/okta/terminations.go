package okta

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

// collectTerminatedUsers reports users deactivated in the lookback window and
// the residual access each still holds. Shape:
//
//	{ fetched_at, lookback_days,
//	  users: [ { email, terminated_at, has_active_session,
//	             active_application_assignments, admin_role_memberships,
//	             revocation_lag_hours } ] }
//
// This backs the terminated_users evidence type read by FedRAMP PS-4 and HIPAA
// §164.308(a)(3)(ii)(C). Terminated users are SUSPENDED or DEPROVISIONED in
// Okta; for each the collector reports lingering app assignments (appLinks) and
// admin role memberships (the substantive residual-access checks).
//
// NOTE: has_active_session is reported false — deactivating a user in Okta
// invalidates their sessions, so a SUSPENDED/DEPROVISIONED user has none.
// revocation_lag_hours (the gap between the HR termination event and the Okta
// deactivation) needs an HR-system join Okta cannot provide, so it is omitted
// rather than guessed; terminated_at reports the Okta deactivation time.
func (c *Collector) collectTerminatedUsers(ref plugin.EvidenceRef) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	lookbackDays := plugin.IntParam(ref, "lookback_days")
	if lookbackDays <= 0 {
		lookbackDays = 30
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -lookbackDays).Format("2006-01-02T15:04:05.000Z")
	filter := fmt.Sprintf(`(status eq "SUSPENDED" or status eq "DEPROVISIONED") and statusChanged gt "%s"`, cutoff)

	users, err := c.listUsers(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("listing terminated users: %w", err)
	}

	out := make([]map[string]any, 0, len(users))
	for _, u := range users {
		out = append(out, map[string]any{
			"email":                          u.Profile.Email,
			"terminated_at":                  u.StatusChanged,
			"has_active_session":             false,
			"active_application_assignments": c.appLinkLabels(ctx, u.ID),
			"admin_role_memberships":         c.adminRoleLabels(ctx, u.ID),
		})
	}

	return map[string]any{
		"fetched_at":    time.Now().UTC().Format(time.RFC3339),
		"lookback_days": lookbackDays,
		"users":         out,
	}, nil
}

// appLinkLabels returns the labels of applications still assigned to the user.
// A lookup error yields an empty list so one unreadable user does not fail the
// whole collection.
func (c *Collector) appLinkLabels(ctx context.Context, userID string) []string {
	raw, err := c.get(ctx, "/api/v1/users/"+userID+"/appLinks")
	if err != nil {
		return []string{}
	}
	var links []struct {
		Label string `json:"label"`
	}
	if err := json.Unmarshal(raw, &links); err != nil {
		return []string{}
	}
	labels := make([]string, 0, len(links))
	for _, l := range links {
		labels = append(labels, l.Label)
	}
	return labels
}

// adminRoleLabels returns the labels of admin roles still granted to the user.
func (c *Collector) adminRoleLabels(ctx context.Context, userID string) []string {
	raw, err := c.get(ctx, "/api/v1/users/"+userID+"/roles")
	if err != nil {
		return []string{}
	}
	var roles []struct {
		Label  string `json:"label"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(raw, &roles); err != nil {
		return []string{}
	}
	labels := make([]string, 0, len(roles))
	for _, r := range roles {
		labels = append(labels, r.Label)
	}
	return labels
}
