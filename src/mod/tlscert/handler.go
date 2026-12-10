package tlscert

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rtadams89/waymark-proxy/mod/utils"
)

// Handle cert remove
func (m *Manager) HandleCertRemove(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "invalid domain given")
		return
	}
	domain, err = sanitizeCertDomain(domain)
	if err != nil {
		utils.SendErrorResponse(w, "invalid domain given")
		return
	}
	err = m.RemoveCert(domain)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
	}
}

// Handle download of the selected certificate
func (m *Manager) HandleCertDownload(w http.ResponseWriter, r *http.Request) {
	// get the certificate name
	certname, err := utils.GetPara(r, "certname")
	if err != nil {
		utils.SendErrorResponse(w, "invalid certname given")
		return
	}
	certname, err = sanitizeCertDomain(certname)
	if err != nil {
		utils.SendErrorResponse(w, "invalid certname given")
		return
	}

	// check if the cert exists
	pubKey := filepath.Join(filepath.Join(m.CertStore), certname+".key")
	priKey := filepath.Join(filepath.Join(m.CertStore), certname+".pem")

	if utils.FileExists(pubKey) && utils.FileExists(priKey) {
		// Zip them and serve them via http download
		seeking, _ := utils.GetBool(r, "seek")
		if seeking {
			// Existence check only
			utils.SendOK(w)
			return
		}

		// Serve both file in zip
		zipTmpFolder := "./tmp/download"
		os.MkdirAll(zipTmpFolder, 0o775)
		zipFileName := filepath.Join(zipTmpFolder, certname+".zip")
		err := utils.ZipFiles(zipFileName, pubKey, priKey)
		if err != nil {
			http.Error(w, "Failed to create zip file", http.StatusInternalServerError)
			return
		}
		defer os.Remove(zipFileName) // Clean up the zip file after serving

		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": certname + "_export.zip"}))
		w.Header().Set("Content-Type", "application/zip")
		http.ServeFile(w, r, zipFileName)
	} else {
		utils.SendErrorResponse(w, "invalid key-pairs: private key or public key not found in key store")
		return
	}
}

// SetCertAsDefault makes certname the fallback certificate, or with
// clear=true removes the fallback.
func (m *Manager) SetCertAsDefault(w http.ResponseWriter, r *http.Request) {
	if clear, _ := utils.PostBool(r, "clear"); clear {
		m.FallbackCert = ""
		m.saveFallbackConfig()
		utils.SendOK(w)
		return
	}
	certname, err := utils.PostPara(r, "certname")
	if err != nil {
		utils.SendErrorResponse(w, "invalid certname given")
		return
	}

	certname, err = sanitizeCertDomain(certname)
	if err != nil {
		utils.SendErrorResponse(w, "invalid certname given")
		return
	}

	pubKey := filepath.Join(m.CertStore, certname+".pem")
	priKey := filepath.Join(m.CertStore, certname+".key")

	// Check if the cert exists
	if !utils.FileExists(pubKey) || !utils.FileExists(priKey) {
		utils.SendErrorResponse(w, "invalid key-pairs: private key or public key not found in key store")
		return
	}

	m.FallbackCert = certname
	m.saveFallbackConfig()
	m.UpdateLoadedCertList()
	utils.SendOK(w)
}

func (m *Manager) saveFallbackConfig() {
	fbPath := filepath.Join(m.CertStore, "fallback.json")
	data, _ := json.Marshal(map[string]string{"fallbackCert": m.FallbackCert})
	utils.WriteFileAtomic(fbPath, data, 0o644)
}

// List all certificates and map all their domains to the cert filename
func (m *Manager) HandleListDomains(w http.ResponseWriter, r *http.Request) {
	filenames, err := os.ReadDir(m.CertStore)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	certnameToDomainMap := map[string]string{}
	for _, filename := range filenames {
		if filename.IsDir() {
			continue
		}
		certFilepath := filepath.Join(m.CertStore, filename.Name())

		certBtyes, err := os.ReadFile(certFilepath)
		if err != nil {
			m.Logger.PrintAndLog("tls", "Unable to load certificate: "+certFilepath, err)
			continue
		} else {
			// Cert loaded. Check its expiry time
			block, _ := pem.Decode(certBtyes)
			if block != nil {
				cert, err := x509.ParseCertificate(block.Bytes)
				if err == nil {
					certname := strings.TrimSuffix(filepath.Base(certFilepath), filepath.Ext(certFilepath))
					for _, dnsName := range cert.DNSNames {
						certnameToDomainMap[dnsName] = certname
					}
					certnameToDomainMap[cert.Subject.CommonName] = certname
				}
			}
		}
	}

	requireCompact, _ := utils.GetBool(r, "compact")
	if requireCompact {
		result := make(map[string][]string)

		for key, value := range certnameToDomainMap {
			if _, ok := result[value]; !ok {
				result[value] = make([]string, 0)
			}

			result[value] = append(result[value], key)
		}

		js, _ := json.Marshal(result)
		utils.SendJSONResponse(w, string(js))
		return
	}

	js, _ := json.Marshal(certnameToDomainMap)
	utils.SendJSONResponse(w, string(js))
}

// HandleListCertificate returns the names of the stored certificates.
func (m *Manager) HandleListCertificate(w http.ResponseWriter, r *http.Request) {
	filenames, err := m.ListCertDomains()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sort.Strings(filenames)
	response, _ := json.Marshal(filenames)
	w.Header().Set("Content-Type", "application/json")
	w.Write(response)
}

// HandleSelfSignCertGenerate writes a self-signed certificate for cn and the
// host names in domains (a JSON list).
func (m *Manager) HandleSelfSignCertGenerate(w http.ResponseWriter, r *http.Request) {
	cn, err := utils.GetPara(r, "cn")
	if err != nil {
		utils.SendErrorResponse(w, "Common name not provided")
		return
	}

	domains, err := utils.PostPara(r, "domains")
	if err != nil {
		// No alias domains provided, use the common name as the only domain
		domains = "[]"
	}

	SANs := []string{}
	if err := json.Unmarshal([]byte(domains), &SANs); err != nil {
		utils.SendErrorResponse(w, "Invalid domains format: "+err.Error())
		return
	}
	priKeyFilename := domainToFilename(cn, ".key")
	pubKeyFilename := domainToFilename(cn, ".pem")

	err = m.GenerateSelfSignedCertificate(cn, SANs, pubKeyFilename, priKeyFilename)
	if err != nil {
		utils.SendErrorResponse(w, "Failed to generate self-signed certificate: "+err.Error())
		return
	}

	err = m.UpdateLoadedCertList()
	if err != nil {
		utils.SendErrorResponse(w, "Failed to update certificate store: "+err.Error())
		return
	}
	utils.SendOK(w)
}
