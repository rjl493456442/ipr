package notify

import (
	"strings"
	"testing"
)

func TestSMTPPasswordEnvDoesNotExposeConfiguredValue(t *testing.T) {
	config := SMTPConfig{
		Host:           "smtp.example.org",
		Username:       "reporter@example.org",
		Sender:         "reporter@example.org",
		Recipients:     []string{"receiver@example.org"},
		TimeoutSeconds: 5,
	}
	for _, test := range []struct {
		name        string
		passwordEnv string
		marker      string
		wantError   string
	}{
		{"space-separated value", "sampleSecretMarker spaced words", "sampleSecretMarker", "must name an environment variable"},
		{"variable-shaped value", "IP_REPORTER_TEST_DUMMY_PASSWORD_ENV", "IP_REPORTER_TEST_DUMMY_PASSWORD_ENV", "password is missing"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.passwordEnv, "")
			settings := config
			settings.PasswordEnv = test.passwordEnv
			_, err := NewSMTP(settings)
			if err == nil {
				t.Fatal("NewSMTP succeeded with invalid or empty password environment setting")
			}
			if strings.Contains(err.Error(), test.marker) {
				t.Error("startup error exposed the password_env setting")
			}
			if !strings.Contains(err.Error(), test.wantError) {
				t.Errorf("startup error did not contain the expected explanation %q", test.wantError)
			}
		})
	}
	t.Run("reads a valid variable", func(t *testing.T) {
		config.PasswordEnv = "IP_REPORTER_TEST_SMTP_PASSWORD"
		t.Setenv(config.PasswordEnv, "synthetic-smtp-test-password")
		smtp, err := NewSMTP(config)
		if err != nil {
			t.Fatal(err)
		}
		if smtp.password != "synthetic-smtp-test-password" {
			t.Error("NewSMTP did not read the password from the configured variable")
		}
	})
}
