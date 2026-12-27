package bootstrap_test

import (
	"errors"
	"testing"

	"github.com/gatework/wireless/internal/bootstrap"
)

func TestCacheDirectoryRejectsInvalidOverrides(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"   ", "bad\npath", "bad\x00path"} {
		o := bootstrap.Options{Offline: true, Home: t.TempDir(), NoSettings: true, Environ: []string{"WIRELESS_CACHE=" + p}}
		if _, err := bootstrap.Load(t.Context(), o); !errors.Is(err, bootstrap.ErrConfig) {
			t.Fatalf("invalid environment override accepted: %v", err)
		}
		c := &bootstrap.Config{CacheDir: "original"}
		if err := c.SetCacheDirectory(p); !errors.Is(err, bootstrap.ErrConfig) || c.CacheDir != "original" {
			t.Fatalf("invalid flag override changed directory: %v", err)
		}
	}
}
