package main

import (
	"path/filepath"
	"testing"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/rtadams89/waymark-proxy/mod/acme"
	"github.com/rtadams89/waymark-proxy/mod/database"
	"github.com/rtadams89/waymark-proxy/mod/info/logger"
	"github.com/rtadams89/waymark-proxy/mod/tlscert"
)

func TestCertKeyType(t *testing.T) {
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "sys.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if SystemWideLogger == nil {
		SystemWideLogger, _ = logger.NewFmtLogger()
	}
	oldDB := sysdb
	sysdb = db
	defer func() { sysdb = oldDB; applyCertKeyType(tlscert.DefaultKeyType) }()

	initCertKeyType()
	if tlscert.CurrentKeyType() != tlscert.KeyECDSAP384 || acme.CertKeyType() != certcrypto.EC384 {
		t.Fatalf("without a saved key type: %s, %s", tlscert.CurrentKeyType(), acme.CertKeyType())
	}
	db.NewTable(customForkTable)
	db.Write(customForkTable, certKeyTypeKey, tlscert.KeyRSA3072)
	initCertKeyType()
	if tlscert.CurrentKeyType() != tlscert.KeyRSA3072 || acme.CertKeyType() != certcrypto.RSA3072 {
		t.Fatalf("saved RSA 3072: %s, %s", tlscert.CurrentKeyType(), acme.CertKeyType())
	}
	db.Write(customForkTable, certKeyTypeKey, "ecdsa-p256")
	if readCertKeyType() != tlscert.DefaultKeyType {
		t.Fatal("an invalid saved key type was used")
	}
	for _, k := range tlscert.KeyTypes {
		if legoKeyType(k) == "" {
			t.Errorf("%s has no ACME key type", k)
		}
	}
}
