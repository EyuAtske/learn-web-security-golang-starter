package httpserver

import (
	"fmt"
	"net/http"
	"time"
)

func handleSecurityText(w http.ResponseWriter, r *http.Request) {
	expires := time.Now().UTC().Add(180 * 24 * time.Hour).Format(time.RFC3339)

	body := fmt.Sprintf(
		"Contact: mailto:security@bearlysecure.example\nPolicy: https://bearlysecure.example/security-policy\nExpires: %s\n",
		expires,
	)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}
