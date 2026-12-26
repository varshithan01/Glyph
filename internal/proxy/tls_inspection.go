package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var inspectionBypassDomains = []string{
	"bankofamerica.com",
	"chase.com",
	"wellsfargo.com",
	"citi.com",
	"capitalone.com",
	"usbank.com",
	"barclays.co.uk",
	"hsbc.com",
	"hsbc.co.uk",
	"lloydsbank.com",
	"nhs.uk",
	"health.gov",
	"mayoclinic.org",
	"clevelandclinic.org",
	"medlineplus.gov",
	"who.int",
	"cdc.gov",
	"nih.gov",
}

type TLSInspector struct {
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	mu       sync.Mutex
	leafCert map[string]tls.Certificate
	now      func() time.Time
}

func NewTLSInspector(certPath, keyPath string) (*TLSInspector, error) {
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return nil, fmt.Errorf("secure TLS inspection CA private key: %w", err)
		}
		return parseTLSInspector(certPEM, keyPEM)
	}
	if !os.IsNotExist(certErr) && certErr != nil {
		return nil, fmt.Errorf("read TLS inspection CA certificate: %w", certErr)
	}
	if !os.IsNotExist(keyErr) && keyErr != nil {
		return nil, fmt.Errorf("read TLS inspection CA private key: %w", keyErr)
	}
	if certErr == nil || keyErr == nil {
		return nil, fmt.Errorf("TLS inspection CA certificate and private key must both exist")
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate TLS inspection CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate TLS inspection CA serial: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Glyph Local TLS Inspection CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create TLS inspection CA certificate: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return nil, fmt.Errorf("encode TLS inspection CA private key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := persistCA(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	if err := persistCA(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	return parseTLSInspector(certPEM, keyPEM)
}

func parseTLSInspector(certPEM, keyPEM []byte) (*TLSInspector, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("TLS inspection CA certificate PEM is invalid")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse TLS inspection CA certificate: %w", err)
	}
	if !caCert.IsCA {
		return nil, fmt.Errorf("TLS inspection CA certificate is not a CA")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("TLS inspection CA private key PEM is invalid")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse TLS inspection CA private key: %w", err)
	}
	caKey, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("TLS inspection CA private key is not ECDSA")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&caKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("validate TLS inspection CA key: %w", err)
	}
	certPublicKey, err := x509.MarshalPKIXPublicKey(caCert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("validate TLS inspection CA certificate key: %w", err)
	}
	if !equalBytes(publicKey, certPublicKey) {
		return nil, fmt.Errorf("TLS inspection CA certificate and private key do not match")
	}
	return &TLSInspector{
		caCert:   caCert,
		caKey:    caKey,
		leafCert: make(map[string]tls.Certificate),
		now:      time.Now,
	}, nil
}

func persistCA(filename string, content []byte, mode os.FileMode) error {
	directory := filepath.Dir(filename)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create TLS inspection CA directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("secure TLS inspection CA directory: %w", err)
	}
	temporary := filename + ".tmp"
	if err := os.WriteFile(temporary, content, mode); err != nil {
		return fmt.Errorf("write TLS inspection CA material: %w", err)
	}
	if err := os.Chmod(temporary, mode); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("secure TLS inspection CA file: %w", err)
	}
	if err := os.Rename(temporary, filename); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("install TLS inspection CA file: %w", err)
	}
	return nil
}

func (i *TLSInspector) certificate(host string) (tls.Certificate, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	clock := i.now
	if clock == nil {
		clock = time.Now
	}
	now := clock()
	i.mu.Lock()
	defer i.mu.Unlock()
	if cert, exists := i.leafCert[host]; exists {
		if cert.Leaf != nil && now.Add(time.Hour).Before(cert.Leaf.NotAfter) {
			return cert, nil
		}
		delete(i.leafCert, host)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate TLS leaf serial: %w", err)
	}
	if serial.Sign() <= 0 {
		return tls.Certificate{}, fmt.Errorf("TLS certificate serial is invalid")
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate TLS leaf key: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(0, 0, 1),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.caCert, &leafKey.PublicKey, i.caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create TLS leaf certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPEM = append(certPEM, i.caCertificatePEM()...)
	keyPEM, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("encode TLS leaf private key: %w", err)
	}
	certificate, err := tls.X509KeyPair(
		certPEM,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPEM}),
	)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load generated TLS leaf certificate: %w", err)
	}
	certificate.Leaf, err = x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse generated TLS leaf certificate: %w", err)
	}
	i.leafCert[host] = certificate
	return certificate, nil
}

func (i *TLSInspector) caCertificatePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.caCert.Raw})
}

func isInspectionBypassed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, domain := range inspectionBypassDomains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var result byte
	for index := range a {
		result |= a[index] ^ b[index]
	}
	return result == 0
}
