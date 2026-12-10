package main

// The key type of new ACME and self-signed certificates.

import (
	"encoding/json"
	"net/http"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/rtadams89/waymark-proxy/mod/acme"
	"github.com/rtadams89/waymark-proxy/mod/tlscert"
	"github.com/rtadams89/waymark-proxy/mod/utils"
)

const certKeyTypeKey = "certKeyType"

func legoKeyType(k tlscert.KeyType) certcrypto.KeyType {
	switch k {
	case tlscert.KeyRSA2048:
		return certcrypto.RSA2048
	case tlscert.KeyRSA3072:
		return certcrypto.RSA3072
	case tlscert.KeyRSA4096:
		return certcrypto.RSA4096
	}
	return certcrypto.EC384
}

// readCertKeyType returns the saved key type, or the default.
func readCertKeyType() tlscert.KeyType {
	var k tlscert.KeyType
	if sysdb.KeyExists(customForkTable, certKeyTypeKey) {
		if err := sysdb.Read(customForkTable, certKeyTypeKey, &k); err == nil && k.Valid() {
			return k
		}
		SystemWideLogger.PrintAndLog("tls", "The saved certificate key type is not valid; using "+tlscert.DefaultKeyType.Name(), nil)
	}
	return tlscert.DefaultKeyType
}

func applyCertKeyType(k tlscert.KeyType) {
	tlscert.SetKeyType(k)
	acme.SetCertKeyType(legoKeyType(k))
}

// initCertKeyType applies the saved key type; run before the certificate
// manager starts.
func initCertKeyType() {
	applyCertKeyType(readCertKeyType())
}

type certKeyTypeOption struct {
	ID   tlscert.KeyType `json:"id"`
	Name string          `json:"name"`
}

// HandleCertKeyType: GET returns the key type and the choices; POST
// keyType=<id> saves it and replaces the self-signed certificates Waymark
// manages.
func HandleCertKeyType(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		opts := []certKeyTypeOption{}
		for _, k := range tlscert.KeyTypes {
			opts = append(opts, certKeyTypeOption{ID: k, Name: k.Name()})
		}
		js, _ := json.Marshal(map[string]any{"keyType": readCertKeyType(), "keyTypes": opts, "default": tlscert.DefaultKeyType})
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		raw, _ := utils.PostPara(r, "keyType")
		k := tlscert.KeyType(raw)
		if !k.Valid() {
			utils.SendErrorResponse(w, "unknown key type")
			return
		}
		sysdb.NewTable(customForkTable)
		if err := sysdb.Write(customForkTable, certKeyTypeKey, k); err != nil {
			utils.SendErrorResponse(w, "cannot save the key type")
			return
		}
		applyCertKeyType(k)
		SystemWideLogger.PrintAndLog("tls", "Key type of new certificates set to "+k.Name(), nil)
		if tlsCertManager != nil {
			tlsCertManager.EnsureLocalCert()
		}
		adminCertSync(adminRule())
		utils.SendOK(w)
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}
