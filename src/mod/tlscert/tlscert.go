package tlscert

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/info/logger"
	"github.com/rtadams89/waymark-proxy/mod/utils"
)

type CertCache struct {
	Cert   *x509.Certificate
	PubKey string
	PriKey string
}

type HostSpecificTlsBehavior struct {
	DisableSNI                       bool              // If SNI is disabled for this server name
	DisableLegacyCertificateMatching bool              //If legacy certificate matching is disabled for this server name
	EnableAutoHTTPS                  bool              //If auto HTTPS is enabled for this server name
	PreferredCertificate             map[string]string //Preferred certificate for this server name, if empty, use the first matching certificate
}

type Manager struct {
	CertStore    string         //Path where all the certs are stored
	LoadedCerts  []*CertCache   //A list of loaded certs
	Logger       *logger.Logger //System wide logger for debug mesage
	FallbackCert string         // Name of the fallback/default certificate

	/* External handlers */
	hostSpecificTlsBehavior func(serverName string) (*HostSpecificTlsBehavior, error) // Function to get host specific TLS behavior, if nil, use global TLS options
}

const (
	defaultPublicCertFileMode os.FileMode = 0644
	defaultPrivateKeyFileMode os.FileMode = 0600

	// Served when no certificate matches and no fallback is set
	localCertFile     = "./tmp/localhost.pem"
	localKeyFile      = "./tmp/localhost.key"
	localCertValidity = 10 * 365 * 24 * time.Hour
)

// EnsureLocalCert writes a new self-signed certificate for localhost unless
// one with the current key type exists.
func (m *Manager) EnsureLocalCert() error {
	if CertificateKeyType(localCertFile) == CurrentKeyType() && utils.FileExists(localKeyFile) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(localCertFile), 0775); err != nil {
		return err
	}
	if err := writeSelfSigned(localCertFile, localKeyFile, []string{"localhost"}, localCertValidity); err != nil {
		m.Logger.PrintAndLog("tls", "Cannot write the self-signed certificate for connections no certificate matches", err)
		return err
	}
	m.Logger.PrintAndLog("tls", "Self-signed certificate ("+CurrentKeyType().Name()+") written for connections no certificate matches", nil)
	return nil
}

// writeFileWithMode joins relativeName onto baseDir and writes data to the
// result with the exact requested permission bits.
func writeFileWithMode(baseDir, relativeName string, data []byte, mode os.FileMode) error {
	resolvedPath, err := safeJoin(baseDir, relativeName)
	if err != nil {
		return err
	}

	// Durable and atomic, with the exact mode (not reduced by the umask)
	return utils.WriteFileAtomic(resolvedPath, data, mode)
}

// safeJoin joins name onto baseDir and verifies the resulting absolute path
// is still located inside baseDir, rejecting any ../
func safeJoin(baseDir, name string) (string, error) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	absBase = filepath.Clean(absBase)

	joined := filepath.Join(absBase, name)

	if joined != absBase && !strings.HasPrefix(joined, absBase+string(filepath.Separator)) {
		return "", fmt.Errorf("invalid filename %q: resolved path escapes base directory %q", name, baseDir)
	}
	return joined, nil
}

func NewManager(certStore string, logger *logger.Logger) (*Manager, error) {
	if !utils.FileExists(certStore) {
		os.MkdirAll(certStore, 0775)
	}

	thisManager := Manager{
		CertStore:               certStore,
		LoadedCerts:             []*CertCache{},
		hostSpecificTlsBehavior: defaultHostSpecificTlsBehavior, //Default to no SNI and no auto HTTPS
		Logger:                  logger,
	}

	// Restore fallback cert name from metadata file
	if data, err := os.ReadFile(filepath.Join(certStore, "fallback.json")); err == nil {
		var fb struct {
			FallbackCert string `json:"fallbackCert"`
		}
		if json.Unmarshal(data, &fb) == nil && fb.FallbackCert != "" {
			thisManager.FallbackCert = fb.FallbackCert
		}
	}

	thisManager.EnsureLocalCert()

	err := thisManager.UpdateLoadedCertList()
	if err != nil {
		return nil, err
	}

	return &thisManager, nil
}

// GetDefaultHostSpecificTlsBehavior returns the TLS behavior used when none is defined for a server name
func GetDefaultHostSpecificTlsBehavior() *HostSpecificTlsBehavior {
	return &HostSpecificTlsBehavior{
		DisableSNI:                       false,
		DisableLegacyCertificateMatching: false,
		EnableAutoHTTPS:                  false,
		PreferredCertificate:             map[string]string{}, // No preferred certificate, use the first matching certificate
	}
}

func defaultHostSpecificTlsBehavior(serverName string) (*HostSpecificTlsBehavior, error) {
	return GetDefaultHostSpecificTlsBehavior(), nil
}

func (m *Manager) SetHostSpecificTlsBehavior(fn func(serverName string) (*HostSpecificTlsBehavior, error)) {
	m.hostSpecificTlsBehavior = fn
}

// Update domain mapping from file
func (m *Manager) UpdateLoadedCertList() error {
	//Get a list of certificates from file
	domainList, err := m.ListCertDomains()
	if err != nil {
		return err
	}

	//Load each of the certificates into memory
	certList := []*CertCache{}
	for _, certname := range domainList {
		//Read their certificate into memory
		pubKey := filepath.Join(m.CertStore, certname+".pem")
		priKey := filepath.Join(m.CertStore, certname+".key")
		certificate, err := tls.LoadX509KeyPair(pubKey, priKey)
		if err != nil {
			m.Logger.PrintAndLog("tls", "Certificate load failed: "+certname, err)
			continue
		}

		for _, thisCert := range certificate.Certificate {
			loadedCert, err := x509.ParseCertificate(thisCert)
			if err != nil {
				//Error pasring cert, skip this byte segment
				m.Logger.PrintAndLog("tls", "Certificate parse failed: "+certname, err)
				continue
			}

			thisCacheEntry := CertCache{
				Cert:   loadedCert,
				PubKey: pubKey,
				PriKey: priKey,
			}
			certList = append(certList, &thisCacheEntry)
		}
	}

	//Replace runtime cert array
	m.LoadedCerts = certList

	return nil
}

// Match cert by CN
func (m *Manager) CertMatchExists(serverName string) bool {
	for _, certCacheEntry := range m.LoadedCerts {
		if certCacheEntry.Cert.VerifyHostname(serverName) == nil || certCacheEntry.Cert.Issuer.CommonName == serverName {
			return true
		}
	}
	return false
}

// Get cert entry by matching server name, return pubKey and priKey if found
// check with CertMatchExists before calling to the load function
func (m *Manager) GetCertByX509CNHostname(serverName string) (string, string) {
	for _, certCacheEntry := range m.LoadedCerts {
		if certCacheEntry.Cert.VerifyHostname(serverName) == nil || certCacheEntry.Cert.Issuer.CommonName == serverName {
			return certCacheEntry.PubKey, certCacheEntry.PriKey
		}
	}

	return "", ""
}

// Return a list of domains by filename
func (m *Manager) ListCertDomains() ([]string, error) {
	filenames, err := m.ListCerts()
	if err != nil {
		return []string{}, err
	}

	//Remove certificates where there are missing public key or private key
	filenames = getCertPairs(filenames)

	return filenames, nil
}

// Return a list of cert files (public and private keys)
func (m *Manager) ListCerts() ([]string, error) {
	certs, err := os.ReadDir(m.CertStore)
	if err != nil {
		return []string{}, err
	}

	filenames := make([]string, 0, len(certs))
	for _, cert := range certs {
		if !cert.IsDir() {
			filenames = append(filenames, cert.Name())
		}
	}

	return filenames, nil
}

// Get a certificate from disk where its certificate matches with the helloinfo
func (m *Manager) GetCert(helloInfo *tls.ClientHelloInfo) (*tls.Certificate, error) {
	// Look for the certificate by hostname, or without SNI by the address connected to
	pubKey, priKey, err := m.GetCertificateByHostname(serverNameOrLocalIP(helloLocal{helloInfo.Conn}, helloInfo.ServerName))
	if err != nil {
		m.Logger.PrintAndLog("tls", "Failed to get certificate for "+helloInfo.ServerName, err)
		return nil, err
	}

	//Load the cert and serve it
	cer, err := tls.LoadX509KeyPair(pubKey, priKey)
	if err != nil {
		return nil, nil
	}

	return &cer, nil
}

// GetCertificateByHostname returns the certificate and private key for a given hostname
func (m *Manager) GetCertificateByHostname(hostname string) (string, string, error) {
	//Check if the domain corrisponding cert exists
	pubKey := localCertFile
	priKey := localKeyFile

	tlsBehavior, err := m.hostSpecificTlsBehavior(hostname)
	if err != nil {
		tlsBehavior, _ = defaultHostSpecificTlsBehavior(hostname)
	}
	preferredCertificate, ok := tlsBehavior.PreferredCertificate[hostname]
	if !ok {
		preferredCertificate = ""
	}

	if tlsBehavior.DisableSNI && preferredCertificate != "" &&
		utils.FileExists(filepath.Join(m.CertStore, preferredCertificate+".pem")) &&
		utils.FileExists(filepath.Join(m.CertStore, preferredCertificate+".key")) {
		//User setup a Preferred certificate, use the preferred certificate directly
		pubKey = filepath.Join(m.CertStore, preferredCertificate+".pem")
		priKey = filepath.Join(m.CertStore, preferredCertificate+".key")
	} else {
		if !tlsBehavior.DisableLegacyCertificateMatching &&
			utils.FileExists(filepath.Join(m.CertStore, hostname+".pem")) &&
			utils.FileExists(filepath.Join(m.CertStore, hostname+".key")) {
			// Legacy matching by file name
			pubKey = filepath.Join(m.CertStore, hostname+".pem")
			priKey = filepath.Join(m.CertStore, hostname+".key")
		} else if !tlsBehavior.DisableSNI &&
			m.CertMatchExists(hostname) {
			//SNI scan match, find the first matching certificate
			pubKey, priKey = m.GetCertByX509CNHostname(hostname)
		} else if tlsBehavior.EnableAutoHTTPS {
		} else {
			//Fallback to the configured fallback certificate
			if m.DefaultCertExists() {
				pubKey = filepath.Join(m.CertStore, m.FallbackCert+".pem")
				priKey = filepath.Join(m.CertStore, m.FallbackCert+".key")
			}
		}
	}
	return pubKey, priKey, nil
}

// Check if both the default cert public key and private key exists
func (m *Manager) DefaultCertExists() bool {
	if m.FallbackCert == "" {
		return false
	}
	return utils.FileExists(filepath.Join(m.CertStore, m.FallbackCert+".pem")) && utils.FileExists(filepath.Join(m.CertStore, m.FallbackCert+".key"))
}

// Check if the default cert exists returning seperate results for pubkey and prikey
func (m *Manager) DefaultCertExistsSep() (bool, bool) {
	if m.FallbackCert == "" {
		return false, false
	}
	return utils.FileExists(filepath.Join(m.CertStore, m.FallbackCert+".pem")), utils.FileExists(filepath.Join(m.CertStore, m.FallbackCert+".key"))
}

func sanitizeCertDomain(domain string) (string, error) {
	domain = strings.TrimSpace(domain)
	if domain != filepath.Base(domain) {
		return "", fmt.Errorf("invalid domain")
	}
	if strings.Contains(domain, "/") || strings.Contains(domain, "\\") {
		return "", fmt.Errorf("invalid domain")
	}
	if domain == "" || domain == "." || domain == ".." {
		return "", fmt.Errorf("invalid domain")
	}
	return domain, nil
}

// Delete the cert if exists
func (m *Manager) RemoveCert(domain string) error {
	domain, err := sanitizeCertDomain(domain)
	if err != nil {
		return err
	}

	pubKey := filepath.Join(m.CertStore, domain+".pem")
	priKey := filepath.Join(m.CertStore, domain+".key")
	if utils.FileExists(pubKey) {
		err = os.Remove(pubKey)
		if err != nil {
			return err
		}
	}

	if utils.FileExists(priKey) {
		err = os.Remove(priKey)
		if err != nil {
			return err
		}
	}

	m.UpdateLoadedCertList()
	return nil
}
