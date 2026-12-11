//go:build !unix

package bycsmessenger

import "context"

// lockFile: ohne flock nur prozesslokale Sperre (tenantLock). Mehrere
// Prozesse pro Tenant sind auf diesen Plattformen nicht abgesichert.
func lockFile(_ context.Context, _ string) (func(), error) {
	return func() {}, nil
}
