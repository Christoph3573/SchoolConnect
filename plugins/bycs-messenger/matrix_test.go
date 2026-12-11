//go:build goolm

package bycsmessenger

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/id"

	coreerrors "schoolconnect/internal/core/errors"
)

func TestOpenStoresAndLoadCrypto(t *testing.T) {
	t.Setenv("SCHOOLCONNECT_CONFIG_DIR", t.TempDir())
	p := New(nil)
	ts := &tenantSession{tenant: "42", dir: p.tenantDir("42")}
	s := storedSession{
		UserID:   "@42:matrix.messenger.bycs.de",
		DeviceID: "TESTDEVICE",
	}
	ctx := context.Background()
	if err := p.openStores(ctx, ts, s); err != nil {
		t.Fatalf("openStores: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ts.dir, "crypto.db")); err != nil {
		t.Fatalf("crypto.db fehlt: %v", err)
	}

	cli, err := mautrix.NewClient("https://matrix.messenger.bycs.de", id.UserID(s.UserID), "dummy")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cli.DeviceID = id.DeviceID(s.DeviceID)
	cli.StateStore = ts.state
	cli.Store = ts.store
	zl := zerolog.Nop()
	mach := crypto.NewOlmMachine(cli, &zl, ts.store, ts.state)
	if err := mach.Load(ctx); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if mach.GetAccount() == nil {
		t.Fatal("Olm-Account ist nil")
	}
	ts.closeDB()

	// Erneutes Öffnen muss die Migrationen idempotent ausführen.
	ts2 := &tenantSession{tenant: "42", dir: p.tenantDir("42")}
	if err := p.openStores(ctx, ts2, s); err != nil {
		t.Fatalf("openStores (reopen): %v", err)
	}
	ts2.closeDB()
}

func TestTenantRequired(t *testing.T) {
	p := New(nil)
	_, err := p.status(context.Background(), nil)
	ce, ok := err.(*coreerrors.Error)
	if !ok || ce.Code != coreerrors.CodeUnauthorized {
		t.Fatalf("erwartet CodeUnauthorized, bekommen %v", err)
	}
}
