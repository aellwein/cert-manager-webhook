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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/issuer/acme/dns/webhook"
	authorizationv1 "k8s.io/api/authorization/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes/scheme"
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
func kubernetes(t *testing.T, clientCA, proxyCA []byte, asked func(authorizationv1.SubjectAccessReviewSpec)) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		configMap := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name": "extension-apiserver-authentication", "namespace": "kube-system", "resourceVersion": "1",
			},
			"data": map[string]string{
				// Of the clients of the API server. The Go library wants it; nobody here has such a certificate.
				"client-ca-file":                     string(clientCA),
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
				// The Go library takes the list itself from the watch.
				if r.URL.Query().Get("sendInitialEvents") == "true" {
					events := json.NewEncoder(w)
					_ = events.Encode(map[string]any{"type": "ADDED", "object": configMap})
					_ = events.Encode(map[string]any{"type": "BOOKMARK", "object": map[string]any{
						"apiVersion": "v1",
						"kind":       "ConfigMap",
						"metadata": map[string]any{
							"resourceVersion": "1",
							"annotations":     map[string]string{"k8s.io/initial-events-end": "true"},
						},
					}})
				}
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
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			// The Go library writes protobuf.
			review := &authorizationv1.SubjectAccessReview{}
			if _, _, err := scheme.Codecs.UniversalDeserializer().Decode(body, nil, review); err != nil {
				t.Errorf("an access review that cannot be read: %v", err)
			}
			asked(review.Spec)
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

// build runs the command that builds a webhook.
func build(t *testing.T, directory, name string, arguments ...string) {
	t.Helper()
	command := exec.Command(name, arguments...)
	command.Dir, command.Stderr = directory, os.Stderr
	if err := command.Run(); err != nil {
		t.Fatal(err)
	}
}

// library builds the example webhook of the library.
func library(t *testing.T) string {
	t.Helper()
	build(t, "..", "cargo", "build", "--quiet", "--example", "log")
	target := os.Getenv("CARGO_TARGET_DIR")
	if target == "" {
		target = "../target"
	}
	return filepath.Join(target, "debug", "examples", "log")
}

// reference builds the webhook on the Go library.
func reference(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "goref")
	build(t, ".", "go", "build", "-o", binary, "./goref")
	return binary
}

// start runs a webhook with the arguments of the Helm charts and returns how to reach it as the
// API server does. asked is told of each access review.
func start(t *testing.T, binary string, asked func(authorizationv1.SubjectAccessReviewSpec), arguments ...string) *rest.Config {
	t.Helper()
	directory := t.TempDir()
	servingCA, _ := issue(t, "serving", nil)
	serving, servingKey := issue(t, "webhook", servingCA)
	proxyCA, _ := issue(t, "front proxy", nil)
	clientCA, _ := issue(t, "clients", nil)
	proxy, proxyKey := issue(t, "front-proxy-client", proxyCA)
	kubeconfig := fmt.Sprintf("apiVersion: v1\nkind: Config\ncurrent-context: fake\n"+
		"clusters: [{name: fake, cluster: {server: '%s'}}]\n"+
		"contexts: [{name: fake, context: {cluster: fake, user: fake}}]\n"+
		"users: [{name: fake, user: {}}]\n", kubernetes(t, clientCA.pem, proxyCA.pem, asked).URL)

	port := freePort(t)
	path := write(t, directory, "kubeconfig", []byte(kubeconfig))
	for i := range arguments {
		arguments[i] = strings.ReplaceAll(arguments[i], "KUBECONFIG", path)
	}
	process := exec.Command(binary, append(arguments,
		"--tls-cert-file="+write(t, directory, "tls.crt", serving.pem),
		"--tls-private-key-file="+write(t, directory, "tls.key", servingKey),
		fmt.Sprintf("--secure-port=%d", port))...)
	process.Env = append(os.Environ(), "GROUP_NAME="+group, "KUBECONFIG="+path)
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
		answer, err := health.Get(config.Host + "/readyz")
		if err == nil {
			answer.Body.Close()
		}
		if err == nil && answer.StatusCode == http.StatusOK {
			return config
		}
		if time.Now().After(deadline) {
			t.Fatalf("the webhook does not answer: %v", err)
		}
	}
}

// answered is what a webhook made of a request: the status, and what it asked the API server
// about the user.
type answered struct {
	Status int
	Asked  []authorizationv1.SubjectAccessReviewSpec
}

// ask sends a request to the webhook as the API server does for user.
func ask(t *testing.T, config *rest.Config, user string, groups []string, method, path, body string) int {
	t.Helper()
	as := rest.CopyConfig(config)
	as.WrapTransport = transport.WrapperFunc(func(next http.RoundTripper) http.RoundTripper {
		return transport.NewAuthProxyRoundTripper(user, "", groups, nil, next)
	})
	client, err := rest.HTTPClientFor(as)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(method, as.Host+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode
}

// What the API server and cert-manager ask of a webhook is answered as the Go library answers it,
// and the API server is asked the same about the user.
func TestAsTheGoLibrary(t *testing.T) {
	var lock sync.Mutex
	var reviews []authorizationv1.SubjectAccessReviewSpec
	note := func(spec authorizationv1.SubjectAccessReviewSpec) {
		lock.Lock()
		defer lock.Unlock()
		// Only what the decision is made from, in an order that does not matter.
		slices.Sort(spec.Groups)
		spec.Extra, spec.UID = nil, ""
		if resource := spec.ResourceAttributes; resource != nil {
			spec.ResourceAttributes = &authorizationv1.ResourceAttributes{
				Group: resource.Group, Version: resource.Version, Resource: resource.Resource, Verb: resource.Verb,
			}
		}
		reviews = append(reviews, spec)
	}
	webhooks := map[string]*rest.Config{
		"library": start(t, library(t), note),
		"go": start(t, reference(t), note,
			"--authentication-kubeconfig=KUBECONFIG", "--authorization-kubeconfig=KUBECONFIG",
			"--kubeconfig=KUBECONFIG", "--enable-priority-and-fairness=false", "--bind-address=127.0.0.1"),
	}

	// The Go library takes the CA of the front proxy a moment after it says it is ready, and takes
	// everyone for a stranger until then.
	for name, config := range webhooks {
		for attempt, deadline := 0, time.Now().Add(10*time.Second); ; attempt++ {
			user := fmt.Sprintf("early-%s-%d", name, attempt)
			ask(t, config, user, nil, http.MethodGet, "/apis", "")
			lock.Lock()
			known := slices.ContainsFunc(reviews, func(spec authorizationv1.SubjectAccessReviewSpec) bool {
				return spec.User == user
			})
			reviews = nil
			lock.Unlock()
			if known {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s does not take the front proxy", name)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	version := "/apis/" + group + "/v1alpha1"
	payload := `{"apiVersion":"webhook.acme.cert-manager.io/v1alpha1","kind":"ChallengePayload",` +
		`"request":{"uid":"1","action":"Present","type":"dns-01","dnsName":"example.com","key":"key",` +
		`"resourceNamespace":"default","resolvedFQDN":"_acme-challenge.example.com.",` +
		`"resolvedZone":"example.com.","allowAmbientCredentials":false,"config":{}}}`
	for i, request := range []struct {
		method, path, body string
		groups             []string
	}{
		{http.MethodGet, "/apis", "", nil},
		{http.MethodGet, "/apis/" + group, "", nil},
		{http.MethodGet, version, "", nil},
		{http.MethodGet, "/openapi/v2", "", nil},
		{http.MethodGet, "/metrics", "", []string{"system:authenticated"}},
		{http.MethodGet, "/healthz", "", nil},
		{http.MethodPost, version + "/log", payload, []string{"one", "system:authenticated"}},
		{http.MethodPost, version + "/log", payload, []string{"system:unauthenticated"}},
		{http.MethodPost, version + "/log", payload, []string{"system:masters"}},
	} {
		// A user of its own for each, so that no answer is remembered from before.
		user := fmt.Sprintf("user-%d", i)
		got := map[string]answered{}
		for name, config := range webhooks {
			status := ask(t, config, user, request.groups, request.method, request.path, request.body)
			lock.Lock()
			got[name] = answered{status, reviews}
			reviews = nil
			lock.Unlock()
		}
		if !reflect.DeepEqual(got["library"], got["go"]) {
			wanted, _ := json.Marshal(got["go"])
			found, _ := json.Marshal(got["library"])
			t.Errorf("%s %s with the groups %v:\n  Go library %s\n  this one   %s",
				request.method, request.path, request.groups, wanted, found)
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
	config := start(t, library(t), func(authorizationv1.SubjectAccessReviewSpec) {})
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
