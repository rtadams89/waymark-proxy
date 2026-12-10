package acme

import (
	"path/filepath"
	"testing"
	"time"
)

func TestObtainDeadline(t *testing.T) {
	cases := map[int]time.Duration{0: 20 * time.Minute, 120: 20 * time.Minute, 600: 25 * time.Minute}
	for in, want := range cases {
		if got := obtainDeadline(in); got != want {
			t.Errorf("obtainDeadline(%d) = %v, want %v", in, got, want)
		}
	}
}

func TestSetCertStore(t *testing.T) {
	old := acmeCertStoreDir
	defer SetCertStore(old)
	dir := t.TempDir()
	SetCertStore(dir)
	if got, want := certPath("a.example", ".pem"), filepath.Join(dir, "a.example.pem"); got != want {
		t.Errorf("certPath = %q, want %q", got, want)
	}
}
