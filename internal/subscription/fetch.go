package subscription

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/publicip"
)

// MaxBodyBytes bounds a subscription download.
const MaxBodyBytes = 8 << 20

// maxFeedRedirects bounds the redirect chain one feed download may follow.
const maxFeedRedirects = 5

var (
	errFeedDestination = errors.New("subscription destination is not allowed")
	sharedIPv4         = netip.MustParsePrefix("100.64.0.0/10")
)

func newFeedClient(origin *url.URL) *http.Client {
	public := newFeedTransport(netip.AddrPort{})
	var transport http.RoundTripper = public
	if endpoint := localFeedEndpoint(origin); endpoint.IsValid() {
		transport = &localFeedTransport{origin: origin, local: newFeedTransport(endpoint), public: public}
	}
	return &http.Client{Transport: transport, CheckRedirect: checkFeedRedirect}
}

// Keep the local socket exception and its connection pool confined to the
// exact configured origin, before the HTTP transport normalizes the host.
type localFeedTransport struct {
	origin        *url.URL
	local, public *http.Transport
}

func (t *localFeedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if sameFeedOrigin(req.URL, t.origin) {
		return t.local.RoundTrip(req)
	}
	return t.public.RoundTrip(req)
}

func (t *localFeedTransport) CloseIdleConnections() {
	t.local.CloseIdleConnections()
	t.public.CloseIdleConnections()
}

func sameFeedOrigin(a, b *url.URL) bool { return a.Scheme == b.Scheme && a.Host == b.Host }

func localFeedEndpoint(origin *url.URL) netip.AddrPort {
	ip, err := netip.ParseAddr(origin.Hostname())
	if err != nil || !localFeedIP(ip.Unmap()) {
		return netip.AddrPort{}
	}
	port := origin.Port()
	if port == "" {
		port = "80"
		if origin.Scheme == "https" {
			port = "443"
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip, uint16(n))
}

func localFeedIP(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || sharedIPv4.Contains(ip)
}

func newFeedTransport(local netip.AddrPort) *http.Transport {
	var dialer net.Dialer
	// Never use an environment proxy or share connections across fetch policies.
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The transport can outlive the request deadline while dialing.
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			return dialFeed(ctx, network, address, local, net.DefaultResolver.LookupNetIP, dialer.DialContext)
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

func dialFeed(ctx context.Context, network, address string, local netip.AddrPort,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	dial func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicip.Allowed(ip) {
			n, err := strconv.ParseUint(port, 10, 16)
			addr := ip.Unmap()
			if err != nil || !localFeedIP(addr) || n == 0 || uint16(n) != local.Port() ||
				addr != local.Addr().Unmap() || ip.Zone() != local.Addr().Zone() {
				return nil, errFeedDestination
			}
		}
		return dial(ctx, network, net.JoinHostPort(ip.String(), port))
	}

	ips, err := lookup(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	ips = slices.DeleteFunc(ips, func(ip netip.Addr) bool {
		return !publicip.Allowed(ip)
	})
	deadline, hasDeadline := ctx.Deadline()
	dialErr := errFeedDestination
	for i, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dialCtx := ctx
		var cancel context.CancelFunc
		if remaining := len(ips) - i; hasDeadline && remaining > 1 {
			// Leave time for the remaining eligible addresses if this one stalls.
			now := time.Now()
			dialCtx, cancel = context.WithDeadline(ctx, now.Add(deadline.Sub(now)/time.Duration(remaining)))
		}
		// Keep the original HTTP host and TLS name, but do not resolve again when dialing.
		conn, err := dial(dialCtx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		dialErr = err
	}
	return nil, dialErr
}

// checkFeedRedirect keeps provider tokens away from unconfigured origins.
// Tokens live in the feed URL path and query, and Go derives Referer from the full
// previous URL, so a cross-host redirect would hand the token to a server the
// operator never configured. Referer is stripped on every hop, credentials
// stay at the original origin, and an HTTPS feed cannot downgrade to HTTP.
func checkFeedRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxFeedRedirects {
		return fmt.Errorf("stopped after %d redirects", maxFeedRedirects)
	}
	original := via[0].URL
	previous := via[len(via)-1].URL
	if previous.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("subscription redirect cannot downgrade HTTPS")
	}
	req.Header.Del("Referer")
	if !sameFeedOrigin(req.URL, original) {
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		req.URL.User = nil
	}
	return nil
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
	client := newFeedClient(u)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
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
	case errors.Is(err, errFeedDestination):
		return errFeedDestination
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		inner := ue.Err
		var dnsErr *net.DNSError
		if errors.As(inner, &dnsErr) {
			return errors.New("subscription host could not be resolved")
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
		case strings.Contains(text, "failed to parse Location header"):
			return errors.New("subscription redirect was invalid")
		case strings.Contains(text, "stopped after"), strings.Contains(text, "redirect"):
			return errors.New("subscription redirect failed")
		case strings.Contains(text, "x509"), strings.Contains(text, "tls:"), strings.Contains(text, "certificate"):
			return errors.New("subscription TLS handshake failed")
		}
	}
	return errors.New("subscription download failed")
}
