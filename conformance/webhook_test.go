// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

// Package conformance calls the example webhook of the library as cert-manager does, with a fake
// Kubernetes API behind it.
package conformance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/issuer/acme/dns/webhook"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"
)

const group = "acme.example.com"

type authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	pem         []byte
}

// issue creates a certificate and its key, signed by parent, or a CA if there is none.
func issue(t *testing.T, name string, parent *authority) (*authority, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	signer, signerKey := template, key
	if parent == nil {
		template.IsCA, template.BasicConstraintsValid = true, true
		template.KeyUsage, template.ExtKeyUsage = x509.KeyUsageCertSign, nil
	} else {
		signer, signerKey = parent.certificate, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
}

// kubernetes answers what the webhook asks the API server.
func kubernetes(t *testing.T, proxyCA []byte) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		configMap := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name": "extension-apiserver-authentication", "resourceVersion": "1",
			},
			"data": map[string]string{
				"requestheader-client-ca-file":       string(proxyCA),
				"requestheader-allowed-names":        `["front-proxy-client"]`,
				"requestheader-username-headers":     `["X-Remote-User"]`,
				"requestheader-group-headers":        `["X-Remote-Group"]`,
				"requestheader-extra-headers-prefix": `["X-Remote-Extra-"]`,
			},
		}
		switch r.URL.Path {
		case "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication":
			_ = json.NewEncoder(w).Encode(configMap)
		case "/api/v1/namespaces/kube-system/configmaps":
			// A watch that sees no change stays open until the webhook hangs up.
			if r.URL.Query().Get("watch") == "true" {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMapList",
				"metadata":   map[string]any{"resourceVersion": "1"},
				"items":      []any{configMap},
			})
		case "/apis/authorization.k8s.io/v1/subjectaccessreviews":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview",` +
				`"metadata":{},"spec":{},"status":{"allowed":true}}`))
		default:
			t.Errorf("the webhook asked for %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func write(t *testing.T, directory, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// start runs the webhook with the arguments of the Helm charts and returns how to reach it as the
// API server does.
func start(t *testing.T) *rest.Config {
	t.Helper()
	build := exec.Command("cargo", "build", "--quiet", "--example", "log")
	build.Dir, build.Stderr = "..", os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}

	directory := t.TempDir()
	servingCA, _ := issue(t, "serving", nil)
	serving, servingKey := issue(t, "webhook", servingCA)
	proxyCA, _ := issue(t, "front proxy", nil)
	proxy, proxyKey := issue(t, "front-proxy-client", proxyCA)
	kubeconfig := fmt.Sprintf("apiVersion: v1\nkind: Config\ncurrent-context: fake\n"+
		"clusters: [{name: fake, cluster: {server: '%s'}}]\n"+
		"contexts: [{name: fake, context: {cluster: fake, user: fake}}]\n"+
		"users: [{name: fake, user: {}}]\n", kubernetes(t, proxyCA.pem).URL)

	port := freePort(t)
	target := os.Getenv("CARGO_TARGET_DIR")
	if target == "" {
		target = "../target"
	}
	process := exec.Command(filepath.Join(target, "debug", "examples", "log"),
		"--tls-cert-file="+write(t, directory, "tls.crt", serving.pem),
		"--tls-private-key-file="+write(t, directory, "tls.key", servingKey),
		fmt.Sprintf("--secure-port=%d", port))
	process.Env = append(os.Environ(),
		"GROUP_NAME="+group,
		"KUBECONFIG="+write(t, directory, "kubeconfig", []byte(kubeconfig)))
	process.Stdout, process.Stderr = os.Stdout, os.Stderr
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = process.Process.Signal(os.Interrupt)
		if err := process.Wait(); err != nil {
			t.Errorf("the webhook did not stop cleanly: %v", err)
		}
	})

	config := &rest.Config{
		Host:            fmt.Sprintf("https://127.0.0.1:%d", port),
		TLSClientConfig: rest.TLSClientConfig{CAData: servingCA.pem, CertData: proxy.pem, KeyData: proxyKey},
		WrapTransport: transport.WrapperFunc(func(next http.RoundTripper) http.RoundTripper {
			return transport.NewAuthProxyRoundTripper("cert-manager", "", nil, nil, next)
		}),
	}

	roots := x509.NewCertPool()
	roots.AddCert(servingCA.certificate)
	health := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		answer, err := health.Get(config.Host + "/healthz")
		if err == nil {
			answer.Body.Close()
			return config
		}
		if time.Now().After(deadline) {
			t.Fatalf("the webhook does not answer: %v", err)
		}
	}
}

func challenge(t *testing.T, solver, config string) *v1alpha1.ChallengeRequest {
	t.Helper()
	issuer, err := json.Marshal(map[string]any{
		"groupName": group, "solverName": solver, "config": json.RawMessage(config),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &v1alpha1.ChallengeRequest{
		UID:               "1234",
		Type:              "dns-01",
		DNSName:           "example.com",
		Key:               "key",
		ResourceNamespace: "default",
		ResolvedFQDN:      "_acme-challenge.example.com.",
		ResolvedZone:      "example.com.",
		Config:            &apiextensionsv1.JSON{Raw: issuer},
	}
}

func TestWebhook(t *testing.T) {
	config := start(t)
	client := &webhook.Webhook{}
	if err := client.Initialize(config, nil); err != nil {
		t.Fatal(err)
	}

	t.Run("present and clean up", func(t *testing.T) {
		if err := client.Present(challenge(t, "log", `{}`)); err != nil {
			t.Fatalf("present: %v", err)
		}
		if err := client.CleanUp(challenge(t, "log", `{}`)); err != nil {
			t.Fatalf("clean up: %v", err)
		}
	})

	t.Run("a failure arrives with its message", func(t *testing.T) {
		err := client.Present(challenge(t, "log", `{"fail":"no such zone"}`))
		if err == nil || err.Error() != "no such zone" {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("an unknown solver is an error", func(t *testing.T) {
		if err := client.Present(challenge(t, "absent", `{}`)); err == nil {
			t.Fatal("no error")
		}
	})

	t.Run("discovery", func(t *testing.T) {
		discovery, err := discovery.NewDiscoveryClientForConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		resources, err := discovery.ServerResourcesForGroupVersion(group + "/v1alpha1")
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, resource := range resources.APIResources {
			names = append(names, resource.Name+" "+strings.Join(resource.Verbs, ","))
		}
		if len(names) != 1 || names[0] != "log create" {
			t.Fatalf("got %v", names)
		}
	})

	t.Run("aggregated discovery", func(t *testing.T) {
		discovery, err := discovery.NewDiscoveryClientForConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		// There are no resources if the answer is not an aggregated one.
		_, resources, failed, err := discovery.GroupsAndMaybeResources()
		if err != nil {
			t.Fatal(err)
		}
		if len(failed) != 0 {
			t.Fatalf("stale: %v", failed)
		}
		version := resources[schema.GroupVersion{Group: group, Version: "v1alpha1"}]
		if version == nil || len(version.APIResources) != 1 || version.APIResources[0].Name != "log" {
			t.Fatalf("got %v", resources)
		}
	})
}
