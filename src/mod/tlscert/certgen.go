package tlscert

import (
	"time"
)

// GenerateSelfSignedCertificate writes a self-signed certificate with the
// current key type for cn and sans to certFile and keyFile in the
// certificate store.
func (m *Manager) GenerateSelfSignedCertificate(cn string, sans []string, certFile string, keyFile string) error {
	certPath, err := safeJoin(m.CertStore, certFile)
	if err != nil {
		m.Logger.PrintAndLog("tls", "Rejected unsafe certificate filename: "+certFile, err)
		return err
	}
	keyPath, err := safeJoin(m.CertStore, keyFile)
	if err != nil {
		m.Logger.PrintAndLog("tls", "Rejected unsafe key filename: "+keyFile, err)
		return err
	}
	if err := writeSelfSigned(certPath, keyPath, append([]string{cn}, sans...), 365*24*time.Hour); err != nil {
		m.Logger.PrintAndLog("tls", "Failed to generate the self-signed certificate "+certFile, err)
		return err
	}
	m.Logger.PrintAndLog("tls", "Self-signed certificate ("+CurrentKeyType().Name()+") generated: "+certFile+", "+keyFile, nil)
	return nil
}
