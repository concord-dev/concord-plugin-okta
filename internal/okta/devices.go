package okta

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

// collectDeviceInventory reports the managed-device inventory and each device's
// disk-encryption and MDM-enrollment posture. Shape:
//
//	{ fetched_at,
//	  devices: [ { id, os, disk_encryption, mdm_enrolled, accesses_ephi } ] }
//
// This backs the device_inventory evidence type read by HIPAA §164.310(c)
// (workstation security). id/os/disk_encryption/mdm_enrolled come straight from
// the Okta device profile.
//
// NOTE: Okta does not record which devices access ePHI (a business
// classification), so the collector treats every registered device as in-scope
// (accesses_ephi = true) — a fail-closed posture that requires every managed
// device to be encrypted and MDM-enrolled. Operators needing finer scoping can
// filter the inventory downstream.
func (c *Collector) collectDeviceInventory(_ plugin.EvidenceRef) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	raw, err := c.get(ctx, "/api/v1/devices?limit=200")
	if err != nil {
		return nil, fmt.Errorf("listing devices: %w", err)
	}
	var devices []oktaDevice
	if err := json.Unmarshal(raw, &devices); err != nil {
		return nil, fmt.Errorf("parsing devices: %w", err)
	}

	out := make([]map[string]any, 0, len(devices))
	for _, d := range devices {
		out = append(out, map[string]any{
			"id":              d.displayID(),
			"os":              d.os(),
			"disk_encryption": d.diskEncrypted(),
			"mdm_enrolled":    d.Profile.Managed,
			"accesses_ephi":   true,
		})
	}

	return map[string]any{
		"fetched_at": time.Now().UTC().Format(time.RFC3339),
		"devices":    out,
	}, nil
}

type oktaDevice struct {
	ID      string         `json:"id"`
	Status  string         `json:"status"`
	Profile oktaDevProfile `json:"profile"`
}

type oktaDevProfile struct {
	DisplayName        string `json:"displayName"`
	Platform           string `json:"platform"`
	OSVersion          string `json:"osVersion"`
	DiskEncryptionType string `json:"diskEncryptionType"`
	Managed            bool   `json:"managed"`
	Registered         bool   `json:"registered"`
}

// displayID prefers the human-readable device name, falling back to the opaque
// Okta device id.
func (d oktaDevice) displayID() string {
	if d.Profile.DisplayName != "" {
		return d.Profile.DisplayName
	}
	return d.ID
}

func (d oktaDevice) os() string {
	return strings.TrimSpace(d.Profile.Platform + " " + d.Profile.OSVersion)
}

// diskEncrypted reports whether the device encrypts at least some volumes.
// Okta reports NONE (or an empty value) when encryption is off.
func (d oktaDevice) diskEncrypted() bool {
	t := d.Profile.DiskEncryptionType
	return t != "" && t != "NONE"
}
