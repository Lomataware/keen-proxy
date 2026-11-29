package subscription

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// MaxBodyBytes bounds a subscription download.
const MaxBodyBytes = 8 << 20

// maxFeedRedirects bounds the redirect chain one feed download may follow.
const maxFeedRedirects = 5

// feedClient follows redirects with a feed-specific policy: provider tokens
// live in the feed URL path and query, and Go derives Referer from the full
// previous URL, so a cross-host redirect would hand the token to a server the
// operator never configured. Referer is stripped on every hop and credentials
// never leave the original host.
var feedClient = &http.Client{
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxFeedRedirects {
			return fmt.Errorf("stopped after %d redirects", maxFeedRedirects)
		}
		req.Header.Del("Referer")
		if len(via) > 0 && req.URL.Host != via[len(via)-1].URL.Host {
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
		}
		return nil
	},
}

// Fetch downloads a subscription body and its traffic accounting header.
// The caller validates the URL scheme; redirects follow the feed policy and
// the response is size-bounded. Errors are safe categories: raw transport
// error text can embed the feed URL or a provider-controlled Location header,
// and these errors reach the status API and the audit journal.
func Fetch(ctx context.Context, rawURL string) ([]byte, *Userinfo, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, nil, fmt.Errorf("subscription URL must be http:// or https://")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("subscription URL is invalid")
	}
	// Some providers gate feeds on a client User-Agent.
	req.Header.Set("User-Agent", "KeenProxy")
	resp, err := feedClient.Do(req)
	if err != nil {
		return nil, nil, fetchError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("subscription download: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, nil, fetchError(err)
	}
	if len(body) > MaxBodyBytes {
		return nil, nil, fmt.Errorf("subscription response exceeds %d bytes", MaxBodyBytes)
	}
	return body, ParseUserinfo(resp.Header.Get("subscription-userinfo")), nil
}

// fetchError maps transport failures to categories that keep timeout and
// cancellation distinguishable without echoing URLs, tokens or redirect
// targets. Matching runs on internal error text only; nothing is returned.
func fetchError(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("subscription download timed out")
	case errors.Is(err, context.Canceled):
		return errors.New("subscription download canceled")
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		inner := ue.Err
		var dnsErr *net.DNSError
		if errors.As(inner, &dnsErr) {
			return errors.New("subscription host could not be resolved")
		}
		var nested *url.Error
		if errors.As(inner, &nested) {
			// A malformed provider Location surfaces as a nested URL parse error.
			return errors.New("subscription redirect was invalid")
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(inner, &certErr) {
			return errors.New("subscription TLS certificate is not trusted")
		}
		var opErr *net.OpError
		if errors.As(inner, &opErr) {
			if opErr.Timeout() {
				return errors.New("subscription download timed out")
			}
			return errors.New("subscription connection failed")
		}
		text := inner.Error()
		switch {
		case strings.Contains(text, "stopped after"), strings.Contains(text, "redirect"):
			return errors.New("subscription redirect failed")
		case strings.Contains(text, "x509"), strings.Contains(text, "tls:"), strings.Contains(text, "certificate"):
			return errors.New("subscription TLS handshake failed")
		}
	}
	return errors.New("subscription download failed")
}