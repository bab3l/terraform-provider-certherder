package provider

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strconv"
	"testing"
	"time"
)

// ca is a CA of the test's own.
type ca struct {
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	pem      string
	chainPEM string // up to the root
	keyPEM   string
}

func testCA(t *testing.T) *ca { return newCA(t, "Test Root", nil) }

// newCA makes a CA signed by parent, or by itself.
func newCA(t *testing.T, name string, parent *ca) *ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out := &ca{key: key}
	signer := parent
	if signer == nil {
		signer = out
	}
	out.sign(t, name, &key.PublicKey, signer)
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	out.keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))
	return out
}

func (c *ca) sign(t *testing.T, name string, public *ecdsa.PublicKey, signer *ca) {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name, Organization: []string{"Tests"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	template.MaxPathLenZero = signer != c
	parent := signer.cert
	if parent == nil {
		parent = template
		template.NotAfter = time.Now().AddDate(2, 0, 0)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	if c.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	c.pem = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	c.chainPEM = c.pem
	if signer != c {
		c.chainPEM += signer.chainPEM
	}
}

// quoted writes text without ${ or %{ as a Terraform string.
func quoted(s string) string { return strconv.Quote(s) }
