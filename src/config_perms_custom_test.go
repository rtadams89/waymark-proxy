package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/rtadams89/waymark-proxy/mod/dynamicproxy"
)

func TestProxyConfigFilesPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not enforced on Windows")
	}
	old := CONF_HTTP_PROXY
	defer func() { CONF_HTTP_PROXY = old }()
	CONF_HTTP_PROXY = t.TempDir()

	ep := &dynamicproxy.ProxyEndpoint{ProxyType: dynamicproxy.ProxyTypeHost, RootOrMatchingDomain: "a.example.com"}
	if err := SaveReverseProxyConfig(ep); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(CONF_HTTP_PROXY, "a.example.com.config"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("saved rule file mode = %o, want 600", fi.Mode().Perm())
	}

	loose := filepath.Join(CONF_HTTP_PROXY, "b.example.com.config")
	if err := os.WriteFile(loose, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(loose, 0644)
	restrictProxyConfigFiles()
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0600 {
		t.Errorf("existing rule file mode = %o, want 600", fi.Mode().Perm())
	}
}

func TestRestoreZipEntryPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not enforced on Windows")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("conf/ha.json")
	w.Write([]byte(`{"key":"secret"}`))
	zw.Close()
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "conf", "ha.json")
	if err := restoreZipEntry(zr.File[0], dest); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("restored file mode = %o, want 600", fi.Mode().Perm())
	}
}
