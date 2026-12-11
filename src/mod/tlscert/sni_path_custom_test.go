package tlscert

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServerNameStaysInStore(t *testing.T) {
	root := t.TempDir()
	store := filepath.Join(root, "certs")
	if err := os.Mkdir(store, 0700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"outside.pem", "outside.key"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := &Manager{CertStore: store, hostSpecificTlsBehavior: defaultHostSpecificTlsBehavior}
	for _, name := range []string{"../outside", `..\outside`, "a/../../outside"} {
		pub, key, err := m.GetCertificateByHostname(name)
		if err != nil {
			t.Fatal(err)
		}
		if pub != localCertFile || key != localKeyFile {
			t.Errorf("server name %q selected %s and %s", name, pub, key)
		}
	}
}
