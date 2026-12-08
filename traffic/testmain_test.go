package traffic

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

var (
	sharedCAKeyPEM  []byte
	sharedCACertPEM []byte
)

// TestMain generates one shared 2048-bit MITM CA for the entire traffic test
// binary so individual tests do not repeatedly run RSA keygen on every Open().
// TestOpenRestrictsCAKey disables this hook to verify real CA creation + chmod.
func TestMain(m *testing.M) {
	snapshotSweepTick = 20 * time.Millisecond
	tmp, err := os.MkdirTemp("", "artex-traffic-test-ca-*")
	if err == nil {
		defer os.RemoveAll(tmp)
		p, perr := mproxy.NewProxy(&mproxy.Options{
			Addr:        "127.0.0.1:0",
			SslInsecure: true,
			CaRootPath:  tmp,
		})
		if perr == nil {
			_ = p.Close()
			keyBytes, kerr := os.ReadFile(filepath.Join(tmp, "mitmproxy-ca.pem"))
			certBytes, cerr := os.ReadFile(filepath.Join(tmp, "mitmproxy-ca-cert.pem"))
			if kerr == nil && cerr == nil {
				sharedCAKeyPEM = keyBytes
				sharedCACertPEM = certBytes
				testPreseedCA = seedSharedTestCA
			}
		}
	}
	os.Exit(m.Run())
}

func seedSharedTestCA(caDir string) error {
	keyPath := filepath.Join(caDir, "mitmproxy-ca.pem")
	if _, err := os.Stat(keyPath); err == nil {
		return nil
	}
	if err := os.WriteFile(keyPath, sharedCAKeyPEM, 0o644); err != nil {
		return err
	}
	certPath := filepath.Join(caDir, "mitmproxy-ca-cert.pem")
	return os.WriteFile(certPath, sharedCACertPEM, 0o644)
}
