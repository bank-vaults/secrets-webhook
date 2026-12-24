// Copyright © 2026 Bank-Vaults Maintainers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package vault

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/bank-vaults/secrets-webhook/pkg/provider"
)

const (
	webhookJWT         = "webhook-service-account-jwt"
	webhookClientToken = "webhook-client-token"
	webhookEnvValue    = "webhook-env-value"
)

func newMutatorWithFakeServer(t *testing.T) (*mutator, string) {
	t.Helper()

	jwtPath := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(jwtPath, []byte(webhookJWT), 0o600))

	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("VAULT_TOKEN_PATH", filepath.Join(t.TempDir(), "absent"))
	t.Setenv("VAULT_JWT_FILE", jwtPath)
	t.Setenv("WEBHOOK_TEST_ENV", webhookEnvValue)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			_, _ = fmt.Fprintf(w, `{"auth":{"client_token":%q}}`, webhookClientToken)
		case "/v1/secret/data/tenant":
			_, _ = fmt.Fprint(w, `{"data":{"data":{"password":"secret"},"metadata":{}}}`)
		case "/v1/secret/data/large":
			_, _ = fmt.Fprintf(w, `{"data":{"data":{"value":%q},"metadata":{}}}`, strings.Repeat("x", 1<<20))
		case "/v1/auth/token/lookup-self":
			_, _ = fmt.Fprintf(w, `{"data":{"accessor":"accessor","id":%q}}`, r.Header.Get("X-Vault-Token"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	return &mutator{
		config: &Config{Addr: server.URL, Path: "kubernetes", AuthMethod: "jwt", Role: "role", ObjectNamespace: "tenant"},
		logger: slog.New(slog.DiscardHandler),
	}, jwtPath
}

func TestMutate_ObjectReferencesCannotReachTheWebhook(t *testing.T) {
	m, jwtPath := newMutatorWithFakeServer(t)
	k8sClient := fake.NewClientset()
	meta := metav1.ObjectMeta{Name: "object", Namespace: "tenant"}

	tests := map[string]struct {
		key       string
		reference string
		wantErr   string
	}{
		"file": {
			key:       "KEY",
			reference: fmt.Sprintf(`vault:secret/data/tenant#${file %q}`, jwtPath),
			wantErr:   `function "file" not defined`,
		},
		"blob": {
			key:       "KEY",
			reference: fmt.Sprintf(`vault:secret/data/tenant#${blob "file://%s"}`, jwtPath),
			wantErr:   `function "blob" not defined`,
		},
		"env": {
			key:       "KEY",
			reference: `vault:secret/data/tenant#${env "WEBHOOK_TEST_ENV"}`,
			wantErr:   `function "env" not defined`,
		},
		"token passthrough": {
			key:       "VAULT_TOKEN",
			reference: "vault:login",
			wantErr:   "vault:login is not available to untrusted references",
		},
		"token lookup": {
			key:       "KEY",
			reference: "vault:auth/token/lookup-self#id",
			wantErr:   "exposes the client token to untrusted references",
		},
		"template value that contains itself": {
			key:       "KEY",
			reference: `vault:secret/data/tenant#${ $d := dict }${ $_ := set $d "a" $d }${ $d }`,
			wantErr:   "nested too deeply",
		},
	}

	for name, tt := range tests {
		secret := &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{tt.key: []byte(tt.reference)}}
		configMap := &corev1.ConfigMap{ObjectMeta: meta, Data: map[string]string{tt.key: tt.reference}}
		object := &unstructured.Unstructured{Object: map[string]interface{}{
			"apiVersion": "example.com/v1",
			"kind":       "Thing",
			"metadata":   map[string]interface{}{"name": "object", "namespace": "tenant"},
			"spec":       map[string]interface{}{tt.key: tt.reference},
		}}

		mutations := map[string]func(ctx context.Context) error{
			"secret": func(ctx context.Context) error {
				return m.MutateSecret(ctx, provider.SecretMutateRequest{Secret: secret, K8sClient: k8sClient, K8sNamespace: "webhook"})
			},
			"configmap": func(ctx context.Context) error {
				return m.MutateConfigMap(ctx, provider.ConfigMapMutateRequest{ConfigMap: configMap, K8sClient: k8sClient, K8sNamespace: "webhook"})
			},
			"custom resource": func(ctx context.Context) error {
				return m.MutateObject(ctx, provider.ObjectMutateRequest{Object: object, K8sClient: k8sClient, K8sNamespace: "webhook"})
			},
		}
		// Custom resource fields reach the injector under a fixed name, so the token passthrough never applied to them.
		if tt.key == "VAULT_TOKEN" {
			delete(mutations, "custom resource")
		}

		for kind, mutate := range mutations {
			t.Run(name+"/"+kind, func(t *testing.T) {
				require.ErrorContains(t, mutate(t.Context()), tt.wantErr)
			})
		}
	}
}

func TestMutateSecret_ObjectReferencesResolveSecretData(t *testing.T) {
	m, _ := newMutatorWithFakeServer(t)

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "object", Namespace: "tenant"},
		Data: map[string][]byte{
			"KEY":      []byte("vault:secret/data/tenant#password"),
			"TEMPLATE": []byte("vault:secret/data/tenant#${.password | upper}"),
		},
	}

	err := m.MutateSecret(t.Context(), provider.SecretMutateRequest{Secret: secret, K8sClient: fake.NewClientset(), K8sNamespace: "webhook"})
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"KEY": []byte("secret"), "TEMPLATE": []byte("SECRET")}, secret.Data)
}

func TestInlineReferencesInCustomResource(t *testing.T) {
	m, _ := newMutatorWithFakeServer(t)

	tests := map[string]struct{ value, want, wantErr string }{
		"resolves":      {value: "user:${vault:secret/data/tenant#password}@${vault:secret/data/tenant#${.password | upper}}", want: "user:secret@SECRET"},
		"limits copies": {value: strings.Repeat("${vault:secret/data/large#value}", 20), wantErr: "untrusted references need too much time or memory"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			object := &unstructured.Unstructured{Object: map[string]interface{}{
				"apiVersion": "example.com/v1",
				"kind":       "Thing",
				"metadata":   map[string]interface{}{"name": "object", "namespace": "tenant"},
				"spec":       map[string]interface{}{"key": tt.value},
			}}

			err := m.MutateObject(t.Context(), provider.ObjectMutateRequest{Object: object, K8sClient: fake.NewClientset(), K8sNamespace: "webhook"})
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)

				return
			}
			require.NoError(t, err)
			assert.Equal(t, map[string]interface{}{"key": tt.want}, object.Object["spec"])
		})
	}
}
