package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ip-reporter/internal/state"
)

type Notifier interface {
	Send(context.Context, state.Change) error
}

type SMTPConfig struct {
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	Security       string   `json:"security"`
	Username       string   `json:"username"`
	PasswordEnv    string   `json:"password_env"`
	Sender         string   `json:"sender"`
	Recipients     []string `json:"recipients"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type SMTP struct {
	config   SMTPConfig
	password string
	hostname string
}

var passwordEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func NewSMTP(config SMTPConfig) (*SMTP, error) {
	if config.Host == "" || strings.ContainsAny(config.Host, "\r\n\t ") {
		return nil, errors.New("SMTP host is required")
	}
	if config.Security == "" {
		config.Security = "starttls"
	}
	ports := map[string]int{"starttls": 587, "ssl": 465, "none": 25}
	defaultPort, ok := ports[config.Security]
	if !ok {
		return nil, errors.New("SMTP security must be starttls, ssl or none")
	}
	if config.Port == 0 {
		config.Port = defaultPort
	}
	if config.Port < 1 || config.Port > 65535 {
		return nil, errors.New("SMTP port must be between 1 and 65535")
	}
	if config.TimeoutSeconds <= 0 || int64(config.TimeoutSeconds) > int64((1<<63-1)/time.Second) {
		return nil, errors.New("SMTP timeout_seconds must be a positive number of seconds")
	}
	if len(config.Recipients) == 0 {
		return nil, errors.New("at least one SMTP recipient is required")
	}
	for _, address := range append([]string{config.Sender}, config.Recipients...) {
		parsed, err := mail.ParseAddress(address)
		if err != nil || parsed.Address != address {
			return nil, errors.New("SMTP sender and recipients must be plain email addresses")
		}
	}
	var password string
	if config.Username != "" || config.PasswordEnv != "" {
		if config.Security == "none" || config.Username == "" || config.PasswordEnv == "" {
			return nil, errors.New("SMTP authentication requires TLS, username and password_env")
		}
		if !passwordEnvName.MatchString(config.PasswordEnv) {
			return nil, errors.New("SMTP password_env must name an environment variable, such as IP_REPORTER_SMTP_PASSWORD")
		}
		password = os.Getenv(config.PasswordEnv)
		if strings.TrimSpace(password) == "" {
			return nil, errors.New("SMTP password is missing from the environment variable named by password_env")
		}
	}
	name, _ := os.Hostname()
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		name = "unknown-host"
	}
	return &SMTP{config: config, password: password, hostname: name}, nil
}

func (s *SMTP) Send(ctx context.Context, change state.Change) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.config.TimeoutSeconds)*time.Second)
	defer cancel()
	config := s.config
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(config.Host, strconv.Itoa(config.Port)))
	if err != nil {
		return smtpError("connection", err)
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return smtpError("connection setup", err)
	}

	conn := raw
	tlsConfig := &tls.Config{ServerName: config.Host, MinVersion: tls.VersionTLS12}
	if config.Security == "ssl" {
		secure := tls.Client(raw, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			return smtpError("TLS handshake", err)
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, config.Host)
	if err != nil {
		return smtpError("greeting", err)
	}
	defer client.Close()
	if config.Security == "starttls" {
		if err := client.StartTLS(tlsConfig); err != nil {
			return smtpError("STARTTLS", err)
		}
	}
	if config.Username != "" {
		auth := smtp.PlainAuth("", config.Username, s.password, config.Host)
		if err := client.Auth(auth); err != nil {
			return smtpError("authentication", err)
		}
	}
	if err := client.Mail(config.Sender); err != nil {
		return smtpError("sender", err)
	}
	for _, recipient := range config.Recipients {
		if err := client.Rcpt(recipient); err != nil {
			return smtpError("recipient", err)
		}
	}
	data, err := client.Data()
	if err != nil {
		return smtpError("DATA", err)
	}
	if _, err := data.Write([]byte(s.message(change))); err != nil {
		return smtpError("message transfer", err)
	}
	if err := data.Close(); err != nil {
		return smtpError("message acceptance", err)
	}
	_ = client.Quit()
	return nil
}

func (s *SMTP) message(change state.Change) string {
	action := "detected"
	previous := ""
	if change.Previous != nil {
		action = "changed"
		previous = "Previous public IP: " + *change.Previous + "\r\n"
	}
	subject := fmt.Sprintf("[IP Reporter] %s IPv%d %s: %s", s.hostname, change.Family, action, change.Current)
	return fmt.Sprintf("From: %s\r\nTo: %s\r\nDate: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nHost: %s\r\n%sCurrent public IP: %s\r\nObserved at (UTC): %s\r\n",
		s.config.Sender, strings.Join(s.config.Recipients, ", "), change.ObservedAt.UTC().Format(time.RFC1123Z),
		mime.QEncoding.Encode("UTF-8", subject), s.hostname, previous, change.Current, change.ObservedAt.UTC().Format(time.RFC3339))
}

func smtpError(stage string, err error) error {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return fmt.Errorf("SMTP %s failed (status %d)", stage, reply.Code)
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return fmt.Errorf("SMTP %s timed out", stage)
	}
	return fmt.Errorf("SMTP %s failed", stage)
}
