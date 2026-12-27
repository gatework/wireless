package bootstrap_test

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/trend"
)

func TestSettingsValidateAndLoadRejectSameInput(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"threshold typo":        "thresholds: {echo_los: 0.01}",
		"quality typo":          "quality: {signal: [{value: 20, scores: 15}, {value: 35, score: 90}]}",
		"quality weight":        "quality: {weights: {signal: .nan}}",
		"quality factor":        "quality: {weights: {signals: 0.7}}",
		"roaming typo":          "roaming: {sticky_rsii: 25}",
		"roaming range":         "roaming: {burst: 1}",
		"retention negative":    "history_days: -1",
		"retention overflow":    "history_days: 106752",
		"parallel negative":     "parallel: -1",
		"parallel overflow":     "parallel: 501",
		"cache timeout":         "cache: {timeout: -1s}",
		"cache retry":           "cache: {retry_after: -1s}",
		"cache ttl":             "cache: {ttl: {clients: -1s}}",
		"cache key":             "cache: {ttl: {client: 5m}}",
		"blank cache path":      "cache: {dir: '   '}",
		"invalid event path":    "watch: {events: {file: \"events\\nlog\"}}",
		"foreign platform":      "netdisco: {platforms: [h3c_wireless, cisco_ios]}",
		"missing cache root":    "netdisco: {cache_mode: only}",
		"invalid cache root":    "netdisco: {cache_directory: '  ', cache_namespace: lab}",
		"invalid host override": "netdisco: {host_overrides: {'bad-host': h3c_wireless}}",
		"controller address":    "controllers: [{host: ac.example.com}]",
		"duplicate address":     "controllers: [{host: 192.0.2.10}, {host: 192.0.2.10}]",
		"duplicate id":          "controllers: [{host: 192.0.2.10, id: ac}, {host: 192.0.2.11, id: ac}]",
		"ssh login":             "ssh: {login_timeout: -1s}",
		"ssh command":           "ssh: {command_timeout: -1s}",
		"ssh port":              "ssh: {port: 65536}",
		"ssh retries":           "ssh: {connect_retries: -1}",
		"ssh excessive retries": "ssh: {connect_retries: 6}",
		"ssh replace":           "ssh: {host_key_policy: replace}",
		"ssh policy":            "ssh: {host_key_policy: invalid}",
		"watch interval":        "watch: {interval: 5s}",
		"watch sweep":           "watch: {sweep: invalid}",
		"watch webhook":         "watch: {events: {webhook: ftp://example.com}}",
		"netdisco":              "netdisco: {source: invalid}",
		"timezone":              "timezone: Invalid/Zone",
		"trend missing group":   "trend: {sites: [{controller: ac, site: east}]}",
		"trend duplicate":       "trend: {sites: [{controller: ac, ap_group: g, site: east}, {controller: ac, ap_group: g, site: west}]}",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := bootstrap.ValidateSettings([]byte(body)); !errors.Is(err, bootstrap.ErrConfig) {
				t.Errorf("ValidateSettings(%q) = %v", body, err)
			}
			if _, err := loadSettings(t, body); !errors.Is(err, bootstrap.ErrConfig) {
				t.Errorf("Load(%q) = %v", body, err)
			}
		})
	}
}

func TestSettingsPreserveDefaultsAndSiteMappings(t *testing.T) {
	t.Parallel()
	const body = `
parallel: 0
history_days: 106751
ssh: {port: 65535}
quality: {slack: {signal: 11}}
trend:
  sites:
    - {controller: ac, ap_group: g, site: east}
`
	if err := bootstrap.ValidateSettings([]byte(body)); err != nil {
		t.Fatal(err)
	}
	c, err := loadSettings(t, body)
	if err != nil {
		t.Fatal(err)
	}
	if c.Parallel != 8 || c.History != 106751*24*time.Hour || c.SSH.Port != 65535 {
		t.Errorf("parallel=%d history=%s port=%d", c.Parallel, c.History, c.SSH.Port)
	}
	want := diagnose.DefaultOptions()
	want.Quality.Slack["signal"] = 11
	if !reflect.DeepEqual(c.Models, want) {
		t.Errorf("model overlay replaced defaults: %+v", c.Models)
	}
	sites, err := trend.NewSites([]trend.SiteMapping{{Controller: "ac", APGroup: "g", Site: "east"}})
	if err != nil || !reflect.DeepEqual(c.Sites, sites) {
		t.Errorf("sites = %v, want %v, err %v", c.Sites, sites, err)
	}
}

func loadSettings(t *testing.T, body string) (*bootstrap.Config, error) {
	t.Helper()
	home := t.TempDir()
	path := filepath.Join(home, "wireless.yml")
	write(t, path, body, 0o600)
	return bootstrap.Load(t.Context(), bootstrap.Options{Home: home, ConfigPath: path, Offline: true})
}
