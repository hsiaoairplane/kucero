package controllers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	authorization "k8s.io/api/authorization/v1"
	capi "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/hsiaoairplane/kucero/pkg/pki/signer"
)

// stubClient serves a single CSR and records the certificate patched into it.
type stubClient struct {
	client.Client
	csr *capi.CertificateSigningRequest
}

func (c *stubClient) Get(_ context.Context, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	c.csr.DeepCopyInto(obj.(*capi.CertificateSigningRequest))
	return nil
}

func (c *stubClient) Status() client.SubResourceWriter { return &stubStatusWriter{client: c} }

type stubStatusWriter struct {
	client.SubResourceWriter
	client *stubClient
}

func (w *stubStatusWriter) Patch(_ context.Context, obj client.Object, _ client.Patch, _ ...client.SubResourcePatchOption) error {
	w.client.csr = obj.(*capi.CertificateSigningRequest).DeepCopy()
	return nil
}

func newTestSigner(t *testing.T) *signer.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	for file, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile:  {Type: "EC PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := signer.NewSigner(certFile, keyFile, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReconcileOnlySignsLegitimateKubeletServingCSRs(t *testing.T) {
	testSigner := newTestSigner(t)

	tests := []struct {
		name       string
		mutateReq  func(*x509.CertificateRequest)
		mutateCSR  func(*capi.CertificateSigningRequest)
		mutateNode func(*corev1.Node)
		wantSigned bool
	}{
		{name: "legitimate", wantSigned: true},
		{name: "other signer", mutateCSR: func(c *capi.CertificateSigningRequest) {
			c.Spec.SignerName = capi.KubeAPIServerClientKubeletSignerName
		}},
		{name: "requestor not in system:nodes", mutateCSR: func(c *capi.CertificateSigningRequest) {
			c.Spec.Groups = []string{"system:authenticated"}
		}},
		{name: "denied", mutateCSR: func(c *capi.CertificateSigningRequest) {
			c.Status.Conditions = []capi.CertificateSigningRequestCondition{{Type: capi.CertificateDenied, Status: corev1.ConditionTrue}}
		}},
		{name: "foreign DNS SAN", mutateReq: func(r *x509.CertificateRequest) {
			r.DNSNames = append(r.DNSNames, "node-02")
		}},
		{name: "foreign IP SAN", mutateReq: func(r *x509.CertificateRequest) {
			r.IPAddresses = append(r.IPAddresses, net.ParseIP("10.96.0.1"))
		}},
		{
			name: "API server name, even if published in node status",
			mutateReq: func(r *x509.CertificateRequest) {
				r.DNSNames = append(r.DNSNames, "kubernetes.default.svc")
			},
			mutateNode: func(n *corev1.Node) {
				n.Status.Addresses = append(n.Status.Addresses, corev1.NodeAddress{Type: corev1.NodeInternalDNS, Address: "kubernetes.default.svc"})
			},
		},
		{name: "URI SAN", mutateReq: func(r *x509.CertificateRequest) {
			r.URIs = []*url.URL{{Scheme: "spiffe", Host: "cluster.local", Path: "/admin"}}
		}},
		{name: "email SAN", mutateReq: func(r *x509.CertificateRequest) {
			r.EmailAddresses = []string{"admin@example.com"}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := &corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "node-01"},
				Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
					{Type: corev1.NodeInternalIP, Address: "192.0.2.10"},
					{Type: corev1.NodeHostName, Address: "node-01"},
				}},
			}
			if tt.mutateNode != nil {
				tt.mutateNode(node)
			}

			x509cr := &x509.CertificateRequest{
				Subject:     pkix.Name{Organization: []string{"system:nodes"}, CommonName: "system:node:node-01"},
				DNSNames:    []string{"node-01"},
				IPAddresses: []net.IP{net.ParseIP("192.0.2.10")},
			}
			if tt.mutateReq != nil {
				tt.mutateReq(x509cr)
			}
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.CreateCertificateRequest(rand.Reader, x509cr, key)
			if err != nil {
				t.Fatal(err)
			}

			csr := &capi.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "csr"},
				Spec: capi.CertificateSigningRequestSpec{
					Request:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
					SignerName: capi.KubeletServingSignerName,
					Usages:     kubeletServerUsages,
					Username:   "system:node:node-01",
					Groups:     []string{"system:nodes", "system:authenticated"},
				},
			}
			if tt.mutateCSR != nil {
				tt.mutateCSR(csr)
			}

			c := &stubClient{csr: csr}
			clientSet := fake.NewSimpleClientset(node, csr.DeepCopy())
			clientSet.PrependReactor("create", "subjectaccessreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, &authorization.SubjectAccessReview{Status: authorization.SubjectAccessReviewStatus{Allowed: true}}, nil
			})

			r := &CertificateSigningRequestSigningReconciler{
				Client: c, ClientSet: clientSet, Signer: testSigner,
				EventRecorder: record.NewFakeRecorder(10),
			}
			if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "csr"}}); err != nil {
				t.Fatalf("Reconcile() error: %v", err)
			}

			if signed := len(c.csr.Status.Certificate) > 0; signed != tt.wantSigned {
				t.Errorf("signed = %v, want %v", signed, tt.wantSigned)
			}
		})
	}
}
