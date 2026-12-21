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

package aws

import (
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	appCommon "github.com/bank-vaults/secrets-webhook/pkg/common"
	"github.com/bank-vaults/secrets-webhook/pkg/provider"
)

const (
	webhookAccessKeyID     = "webhook-key"
	webhookSecretAccessKey = "webhook-secret"
)

func setupWebhookAWSIdentity(t *testing.T, operator map[string]string) {
	t.Helper()

	absent := filepath.Join(t.TempDir(), "absent")
	t.Setenv("AWS_CONFIG_FILE", absent)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", absent)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ACCESS_KEY_ID", webhookAccessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", webhookSecretAccessKey)
	t.Setenv("AWS_SESSION_TOKEN", "")

	for _, key := range []string{
		appCommon.AWSRegionEnvVar,
		appCommon.AWSLoadFromSecretEnvVar,
		appCommon.AWSCredentialsNamespaceEnvVar,
		appCommon.AWSCredentialsSecretNameEnvVar,
		appCommon.AWSTLSSecretARNEnvVar,
		appCommon.AWSCopyCredentialsToPodsEnvVar,
	} {
		t.Setenv(strings.ToUpper(key), "")
	}
	for key, value := range operator {
		t.Setenv(strings.ToUpper(key), value)
	}

	t.Cleanup(viper.Reset)
	appCommon.SetConfigDefaults()
}

func newClientWithCredentialsSecrets() *fake.Clientset {
	secret := func(namespace, name, accessKeyID string) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Data: map[string][]byte{
				"aws_access_key_id":     []byte(accessKeyID),
				"aws_secret_access_key": []byte(accessKeyID + "-secret"),
			},
		}
	}

	return fake.NewClientset(
		secret("tenant", "aws-credentials", "tenant-key"),
		secret("tenant", "custom", "custom-key"),
		secret("victim", "aws-credentials", "victim-key"),
		secret("default", "aws-credentials", "default-key"),
		secret("shared", "shared-credentials", "shared-key"),
		secret("shared", "other", "other-key"),
	)
}

func secretGets(k8sClient *fake.Clientset) []string {
	var gets []string
	for _, action := range k8sClient.Actions() {
		if get, ok := action.(k8stesting.GetAction); ok && action.GetResource().Resource == "secrets" {
			gets = append(gets, get.GetNamespace()+"/"+get.GetName())
		}
	}

	return gets
}

var sharedCredentialsSecret = map[string]string{
	appCommon.AWSCredentialsNamespaceEnvVar:  "shared",
	appCommon.AWSCredentialsSecretNameEnvVar: "shared-credentials",
}

func TestCreateAWSConfig_CredentialsSecretScope(t *testing.T) {
	tests := map[string]struct {
		operator       map[string]string
		annotations    map[string]string
		wantAccessKey  string
		wantSecretGets []string
		wantErr        string
	}{
		"secret in another namespace is refused": {
			annotations: map[string]string{
				appCommon.AWSLoadFromSecret:                 "true",
				appCommon.AWSCredentialsNamespaceAnnotation: "victim",
			},
			wantErr: "AWS credentials secret victim/aws-credentials is not allowed",
		},
		"another secret in the webhook's namespace is refused": {
			operator: sharedCredentialsSecret,
			annotations: map[string]string{
				appCommon.AWSLoadFromSecret:                  "true",
				appCommon.AWSCredentialsSecretNameAnnotation: "other",
			},
			wantErr: "AWS credentials secret shared/other is not allowed",
		},
		"secret in the object's namespace": {
			annotations:    map[string]string{appCommon.AWSLoadFromSecret: "true"},
			wantAccessKey:  "tenant-key",
			wantSecretGets: []string{"tenant/aws-credentials"},
		},
		"secret configured on the webhook": {
			operator:       sharedCredentialsSecret,
			annotations:    map[string]string{appCommon.AWSLoadFromSecret: "true"},
			wantAccessKey:  "shared-key",
			wantSecretGets: []string{"shared/shared-credentials"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			setupWebhookAWSIdentity(t, tt.operator)

			k8sClient := newClientWithCredentialsSecrets()
			object := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "object", Namespace: "tenant", Annotations: tt.annotations}}

			m, err := (&Provider{}).NewMutator(object, slog.New(slog.DiscardHandler))
			require.NoError(t, err)

			awsConfig, err := m.(*mutator).createAWSConfig(t.Context(), k8sClient)
			assert.Equal(t, tt.wantSecretGets, secretGets(k8sClient))

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)

				return
			}
			require.NoError(t, err)

			credentials, err := awsConfig.Credentials.Retrieve(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tt.wantAccessKey, credentials.AccessKeyID)
		})
	}
}

func TestMutatePod_Credentials(t *testing.T) {
	secretKeyRefs := func(secretName string) []corev1.EnvVar {
		secretKeyRef := func(name, key string, optional *bool) corev1.EnvVar {
			return corev1.EnvVar{
				Name: name,
				ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
					Key:                  key,
					Optional:             optional,
				}},
			}
		}
		optional := true

		return []corev1.EnvVar{
			secretKeyRef("AWS_ACCESS_KEY_ID", "aws_access_key_id", nil),
			secretKeyRef("AWS_SECRET_ACCESS_KEY", "aws_secret_access_key", nil),
			secretKeyRef("AWS_SESSION_TOKEN", "aws_session_token", &optional),
		}
	}

	tests := map[string]struct {
		operator       map[string]string
		annotations    map[string]string
		wantEnv        []corev1.EnvVar
		wantSecretGets []string
		wantErr        string
	}{
		"webhook identity stays in the webhook": {},
		"webhook identity is copied when the operator opts in": {
			operator: map[string]string{appCommon.AWSCopyCredentialsToPodsEnvVar: "true"},
			wantEnv: []corev1.EnvVar{
				{Name: "AWS_ACCESS_KEY_ID", Value: webhookAccessKeyID},
				{Name: "AWS_SECRET_ACCESS_KEY", Value: webhookSecretAccessKey},
			},
		},
		"secret in the pod's namespace is referenced": {
			annotations: map[string]string{appCommon.AWSLoadFromSecret: "true"},
			wantEnv:     secretKeyRefs("aws-credentials"),
		},
		"secret in the pod's namespace is referenced by its annotated name": {
			annotations: map[string]string{
				appCommon.AWSLoadFromSecret:                  "true",
				appCommon.AWSCredentialsSecretNameAnnotation: "custom",
			},
			wantEnv: secretKeyRefs("custom"),
		},
		"secret in the pod's namespace is referenced even when the operator opts in to copying": {
			operator:    map[string]string{appCommon.AWSCopyCredentialsToPodsEnvVar: "true"},
			annotations: map[string]string{appCommon.AWSLoadFromSecret: "true"},
			wantEnv:     secretKeyRefs("aws-credentials"),
		},
		"secret in another namespace is refused": {
			annotations: map[string]string{
				appCommon.AWSLoadFromSecret:                 "true",
				appCommon.AWSCredentialsNamespaceAnnotation: "victim",
			},
			wantErr: "AWS credentials secret victim/aws-credentials is not allowed",
		},
		"secret configured on the webhook is not copied": {
			operator:    sharedCredentialsSecret,
			annotations: map[string]string{appCommon.AWSLoadFromSecret: "true"},
			wantErr:     "AWS credentials secret shared/shared-credentials is outside the pod's namespace",
		},
		"secret configured on the webhook is copied when the operator opts in": {
			operator: map[string]string{
				appCommon.AWSCredentialsNamespaceEnvVar:  "shared",
				appCommon.AWSCredentialsSecretNameEnvVar: "shared-credentials",
				appCommon.AWSCopyCredentialsToPodsEnvVar: "true",
			},
			annotations: map[string]string{appCommon.AWSLoadFromSecret: "true"},
			wantEnv: []corev1.EnvVar{
				{Name: "AWS_ACCESS_KEY_ID", Value: "shared-key"},
				{Name: "AWS_SECRET_ACCESS_KEY", Value: "shared-key-secret"},
			},
			wantSecretGets: []string{"shared/shared-credentials"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			setupWebhookAWSIdentity(t, tt.operator)

			k8sClient := newClientWithCredentialsSecrets()
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "tenant", Annotations: tt.annotations},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name:    "app",
					Image:   "app:v1",
					Command: []string{"/app"},
					Env:     []corev1.EnvVar{{Name: "SECRET", Value: "arn:aws:secretsmanager:eu-west-1:123456789012:secret:app"}},
				}}},
			}

			m, err := (&Provider{}).NewMutator(pod, slog.New(slog.DiscardHandler))
			require.NoError(t, err)

			err = m.MutatePod(t.Context(), provider.PodMutateRequest{Pod: pod, K8sClient: k8sClient})
			assert.Equal(t, tt.wantSecretGets, secretGets(k8sClient))

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)

				return
			}
			require.NoError(t, err)

			var credentialsEnv []corev1.EnvVar
			for _, env := range pod.Spec.Containers[0].Env {
				if slices.Contains([]string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}, env.Name) {
					credentialsEnv = append(credentialsEnv, env)
				}
			}
			assert.Equal(t, tt.wantEnv, credentialsEnv)
		})
	}
}
