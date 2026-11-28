package subscription

import (
	"strconv"
	"strings"
)

// Userinfo is the traffic accounting providers publish in the
// subscription-userinfo response header. Byte counts are -1 when unknown.
type Userinfo struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
	Expire   int64 `json:"expire"` // unix seconds; 0 when the provider omits it
}

// ParseUserinfo reads "upload=…; download=…; total=…; expire=…" fields.
// It returns nil when the header is absent or carries no recognized field.
func ParseUserinfo(header string) *Userinfo {
	if strings.TrimSpace(header) == "" {
		return nil
	}
	u := &Userinfo{Upload: -1, Download: -1, Total: -1}
	found := false
	for _, part := range strings.Split(header, ";") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			u.Upload, found = n, true
		case "download":
			u.Download, found = n, true
		case "total":
			u.Total, found = n, true
		case "expire":
			u.Expire, found = n, true
		}
	}
	if !found {
		return nil
	}
	return u
}
