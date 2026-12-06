package email

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"

	domain "github.com/sujithnalin/my-money-tracker-go-service/internal/domain/auth"
)

type SMTP struct {
	Address, Username, Password, From string
	Timeout                           time.Duration
	RequireTLS                        bool
}

func (s SMTP) Send(ctx context.Context, eventID, to, subject, body string) error {
	toNorm, err := domain.NormalizeEmail(to)
	if err != nil {
		return err
	}
	from, err := domain.NormalizeEmail(s.From)
	if err != nil {
		return err
	}
	if strings.ContainsAny(subject, "\r\n") || strings.ContainsAny(eventID, "\r\n<> ") {
		return fmt.Errorf("invalid mail header")
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	host, _, err := net.SplitHostPort(s.Address)
	if err != nil {
		return fmt.Errorf("invalid smtp address")
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", s.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err = client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	} else if s.RequireTLS {
		return fmt.Errorf("smtp server lacks STARTTLS")
	}
	if !s.RequireTLS && s.Username != "" {
		return fmt.Errorf("smtp authentication requires TLS")
	}
	if s.Username != "" {
		if err = client.Auth(smtp.PlainAuth("", s.Username, s.Password, host)); err != nil {
			return err
		}
	}
	if err = client.Mail(from); err != nil {
		return err
	}
	if err = client.Rcpt(toNorm); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	message := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: <%s@identity.local>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", from, toNorm, subject, eventID, strings.ReplaceAll(body, "\n", "\r\n"))
	if _, err = writer.Write([]byte(message)); err != nil {
		_ = writer.Close()
		return err
	}
	if err = writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}
