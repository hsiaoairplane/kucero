/*
Copyright 2020 The cert-manager authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controllers

import (
	"crypto/x509"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"

	capi "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/sirupsen/logrus"
)

func hasExactUsages(csr *capi.CertificateSigningRequest, usages []capi.KeyUsage) bool {
	if len(usages) != len(csr.Spec.Usages) {
		return false
	}

	usageMap := map[capi.KeyUsage]struct{}{}
	for _, u := range usages {
		usageMap[u] = struct{}{}
	}

	for _, u := range csr.Spec.Usages {
		if _, ok := usageMap[u]; !ok {
			return false
		}
	}

	return true
}

var kubeletServerUsages = []capi.KeyUsage{
	capi.UsageKeyEncipherment,
	capi.UsageDigitalSignature,
	capi.UsageServerAuth,
}

const (
	nodeUserPrefix = "system:node:"
	nodesGroup     = "system:nodes"
)

func isNodeServingCert(csr *capi.CertificateSigningRequest, x509cr *x509.CertificateRequest) bool {
	if csr.Spec.SignerName != capi.KubeletServingSignerName {
		logrus.Infof("Signer does not match: %s", csr.Spec.SignerName)
		return false
	}
	if !slices.Contains(csr.Spec.Groups, nodesGroup) {
		logrus.Warningf("Requestor %q is not in group %q", csr.Spec.Username, nodesGroup)
		return false
	}
	if len(x509cr.EmailAddresses) > 0 || len(x509cr.URIs) > 0 {
		logrus.Warning("Email and URI SANs are not allowed")
		return false
	}
	if !reflect.DeepEqual([]string{nodesGroup}, x509cr.Subject.Organization) {
		logrus.Warningf("Org does not match: %s", x509cr.Subject.Organization)
		return false
	}
	if (len(x509cr.DNSNames) < 1) || (len(x509cr.IPAddresses) < 1) {
		return false
	}
	if !hasExactUsages(csr, kubeletServerUsages) {
		logrus.Info("Usage does not match")
		return false
	}
	if !strings.HasPrefix(x509cr.Subject.CommonName, nodeUserPrefix) {
		logrus.Warningf("CN does not start with 'system:node': %s", x509cr.Subject.CommonName)
		return false
	}
	if csr.Spec.Username != x509cr.Subject.CommonName {
		logrus.Warningf("X509 CN %q doesn't match CSR username %q", x509cr.Subject.CommonName, csr.Spec.Username)
		return false
	}
	return true
}

// isDeniedOrFailed reports whether the CSR was already rejected. Such a CSR must
// never be signed, no matter how well-formed it is.
func isDeniedOrFailed(csr *capi.CertificateSigningRequest) bool {
	for _, c := range csr.Status.Conditions {
		if c.Type == capi.CertificateDenied || c.Type == capi.CertificateFailed {
			return true
		}
	}
	return false
}

// isReservedDNSName reports whether name could be used to impersonate the API
// server or an in-cluster Service. A node never legitimately needs one.
func isReservedDNSName(name string) bool {
	return name == "localhost" ||
		name == "kubernetes" ||
		strings.HasPrefix(name, "kubernetes.default") ||
		strings.HasSuffix(name, ".svc") ||
		strings.Contains(name, ".svc.") ||
		strings.Contains(name, "*")
}

func normalizeDNSName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// validateNodeSANs checks that every SAN in the request belongs to the node, so
// that one node's credentials cannot obtain a certificate for another host.
//
// Node.status.addresses can be written by the kubelet itself, so reserved names
// are refused even when the Node object lists them.
func validateNodeSANs(node *corev1.Node, x509cr *x509.CertificateRequest) error {
	dnsNames := map[string]struct{}{normalizeDNSName(node.Name): {}}
	var ips []net.IP
	for _, addr := range node.Status.Addresses {
		if ip := net.ParseIP(addr.Address); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames[normalizeDNSName(addr.Address)] = struct{}{}
		}
	}

	for _, name := range x509cr.DNSNames {
		n := normalizeDNSName(name)
		if isReservedDNSName(n) {
			return fmt.Errorf("DNS SAN %q is reserved", name)
		}
		if _, ok := dnsNames[n]; !ok {
			return fmt.Errorf("DNS SAN %q is not an address of node %q", name, node.Name)
		}
	}
	for _, ip := range x509cr.IPAddresses {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return fmt.Errorf("IP SAN %q is reserved", ip)
		}
		if !slices.ContainsFunc(ips, ip.Equal) {
			return fmt.Errorf("IP SAN %q is not an address of node %q", ip, node.Name)
		}
	}
	return nil
}
