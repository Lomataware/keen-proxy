package subscription

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// MaxBodyBytes bounds a subscription download.
const MaxBodyBytes = 8 << 20

// Fetch downloads a subscription body and its traffic accounting header.
// The caller validates the URL scheme; redirects are followed once by the
// default client policy and the response is size-bounded.
func Fetch(ctx context.Context, rawURL string) ([]byte, *Userinfo, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, nil, fmt.Errorf("subscription URL must be http:// or https://")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	// Some providers gate feeds on a client User-Agent.
	req.Header.Set("User-Agent", "KeenProxy")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("subscription download: %w", withoutURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("subscription download: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("subscription download: %w", withoutURL(err))
	}
	if len(body) > MaxBodyBytes {
		return nil, nil, fmt.Errorf("subscription response exceeds %d bytes", MaxBodyBytes)
	}
	return body, ParseUserinfo(resp.Header.Get("subscription-userinfo")), nil
}

// withoutURL strips the request URL from transport errors: provider tokens
// live in the path or query, and these errors reach the status API, the audit
// journal, and support exports long after the URL may have been replaced.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
