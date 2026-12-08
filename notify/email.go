package notify

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

const (
	emailDialTimeout    = 10 * time.Second
	emailSessionTimeout = 45 * time.Second
)

type emailChannel struct{}

func (emailChannel) Kind() string              { return KindEmail }
func (emailChannel) DefaultRatePerMin() int    { return 60 }
func (emailChannel) SecretKeys() []string      { return []string{"password"} }
func (emailChannel) DestinationKeys() []string { return []string{"host", "port", "tls"} }

func (emailChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "host") == "" {
		return errors.New("missing SMTP server address")
	}
	if port := cfgInt(cfg, "port"); port <= 0 || port > 65535 {
		return errors.New("invalid SMTP port (should be 1-65535)")
	}
	from := cfgString(cfg, "from")
	if from == "" {
		return errors.New("missing sender address")
	}
	if strings.ContainsAny(from, "\r\n") {
		return errors.New("sender address must not contain CR or LF characters")
	}
	to := cfgStrings(cfg, "to")
	if len(to) == 0 {
		return errors.New("at least one recipient address is required")
	}
	for _, rcpt := range to {
		if strings.ContainsAny(rcpt, "\r\n") {
			return errors.New("recipient address must not contain CR or LF characters")
		}
	}
	return nil
}

func (c emailChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	host, port := cfgString(cfg, "host"), cfgInt(cfg, "port")
	from, to := cfgString(cfg, "from"), cfgStrings(cfg, "to")
	username, password, implicitTLS := cfgString(cfg, "username"), cfgString(cfg, "password"), cfgBool(cfg, "tls")

	msg, err := buildEmailMessage(from, to, m)
	if err != nil {
		return 0, Permanent(err)
	}

	client, err := emailDial(ctx, net.JoinHostPort(host, strconv.Itoa(port)), host, implicitTLS)
	if err != nil {
		return 0, err
	}
	defer client.Close()

	if !implicitTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return 0, fmt.Errorf("STARTTLS failed: %w", err)
			}
		}
	}
	if username != "" {
		if err := client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			if strings.Contains(err.Error(), "unencrypted connection") {
				return 0, Permanent(fmt.Errorf("refusing to send credentials: the connection is not encrypted. Enable TLS, or use port 465 (implicit TLS), or tick the \"Enable TLS\" checkbox (%w)", err))
			}
			return 0, Permanent(fmt.Errorf("SMTP authentication failed: %w", err))
		}
	}
	if err := client.Mail(from); err != nil {
		return 0, smtpStageError(fmt.Sprintf("sender %s rejected", from), err)
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil {
			return 0, smtpStageError(fmt.Sprintf("recipient %s rejected", rcpt), err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return 0, fmt.Errorf("SMTP DATA failed: %w", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return 0, fmt.Errorf("failed to write the email body: %w", err)
	}
	if err := w.Close(); err != nil {
		return 0, fmt.Errorf("failed to submit the email: %w", err)
	}
	_ = client.Quit()
	return len(m.Items), nil
}

// emailDial dials SMTP with blockInternalDial (SSRF guard) and a session deadline.
func emailDial(ctx context.Context, addr, host string, implicitTLS bool) (*smtp.Client, error) {
	d := &net.Dialer{Timeout: emailDialTimeout, Control: blockInternalDial}
	var (
		conn net.Conn
		err  error
	)
	if implicitTLS {
		td := &tls.Dialer{
			NetDialer: d,
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}
		conn, err = td.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to connect to the SMTP server: %w", err)
	}
	deadline := time.Now().Add(emailSessionTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("SMTP handshake failed: %w", err)
	}
	return client, nil
}

// smtpStageError marks SMTP 5xx replies permanent and treats 4xx/unknown as retryable.
func smtpStageError(what string, err error) error {
	if code := smtpReplyCode(err.Error()); code >= 500 && code < 600 {
		return Permanent(fmt.Errorf("%s: %w", what, err))
	}
	return fmt.Errorf("%s: %w", what, err)
}

func smtpReplyCode(text string) int {
	if len(text) < 3 {
		return 0
	}
	n, _ := strconv.Atoi(text[:3])
	return n
}

func buildEmailMessage(from string, to []string, m Message) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n",
		from, strings.Join(to, ", "), mime.QEncoding.Encode("utf-8", htmlTitle(m)))
	encoded := base64.StdEncoding.EncodeToString([]byte(htmlBody(m, 0)))
	for len(encoded) > 76 {
		b.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded + "\r\n")
	return b.String(), nil
}
