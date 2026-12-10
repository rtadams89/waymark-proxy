package tlscert

// Key pairs kept in memory and loaded again when their files change.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type pairStamp struct {
	pubMod, keyMod   time.Time
	pubSize, keySize int64
}

type cachedPair struct {
	stamp pairStamp
	cert  *tls.Certificate
	err   error
}

type pairCache struct {
	mu    sync.Mutex
	pairs map[string]*cachedPair
}

func statPair(pub, key string) (pairStamp, error) {
	p, err := os.Stat(pub)
	if err != nil {
		return pairStamp{}, err
	}
	k, err := os.Stat(key)
	if err != nil {
		return pairStamp{}, err
	}
	return pairStamp{pubMod: p.ModTime(), keyMod: k.ModTime(), pubSize: p.Size(), keySize: k.Size()}, nil
}

// pair returns the key pair in the files pub and key. Each version of the
// files is read once; a pair that cannot be loaded is logged once.
func (m *Manager) pair(pub, key string) (*tls.Certificate, error) {
	st, err := statPair(pub, key)
	if err != nil {
		return nil, err
	}
	id := pub + "\x00" + key
	m.cache.mu.Lock()
	if m.cache.pairs == nil {
		m.cache.pairs = map[string]*cachedPair{}
	}
	c := m.cache.pairs[id]
	m.cache.mu.Unlock()
	if c != nil && c.stamp == st {
		return c.cert, c.err
	}

	c = &cachedPair{stamp: st}
	cert, err := tls.LoadX509KeyPair(pub, key)
	switch {
	case err != nil:
		c.err = err
	case len(cert.Certificate) == 0:
		c.err = errors.New("no certificate in " + pub)
	default:
		if cert.Leaf == nil {
			cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		}
		if err != nil {
			c.err = err
		} else {
			c.cert = &cert
		}
	}
	if c.err != nil && m.Logger != nil {
		m.Logger.PrintAndLog("tls", "Cannot load the certificate "+filepath.Base(pub)+"; connections that need it fail", c.err)
	}
	m.cache.mu.Lock()
	m.cache.pairs[id] = c
	m.cache.mu.Unlock()
	return c.cert, c.err
}

// Pair returns the key pair in the files pub and key.
func (m *Manager) Pair(pub, key string) (*tls.Certificate, error) {
	return m.pair(pub, key)
}
