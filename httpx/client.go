package httpx

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"golang.org/x/oauth2"
)

func ContextWithClient(parent context.Context) context.Context {
	if parent.Value(oauth2.HTTPClient) != nil {
		return parent
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	if p := os.Getenv("PROXY_URL"); p != "" {
		if u, err := url.Parse(p); err == nil {
			tr.Proxy = http.ProxyURL(u)
			if os.Getenv("PROXY_DISABLE_H2") == "1" {
				tr.ForceAttemptHTTP2 = false
			}
		}
	}
	c := &http.Client{Timeout: 15 * time.Second, Transport: tr}
	return context.WithValue(parent, oauth2.HTTPClient, c)
}

func ClientFromContext(ctx context.Context) *http.Client {
	if v := ctx.Value(oauth2.HTTPClient); v != nil {
		if c, ok := v.(*http.Client); ok {
			return c
		}
	}
	return &http.Client{Timeout: 15 * time.Second}
}
