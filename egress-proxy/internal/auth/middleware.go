package auth

import "net/http"

const authHeader = "X-Gatekeeper-Egress-Token"

func RequireSharedSecret(secret string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if secret == "" {
			http.Error(w, "egress auth misconfigured", http.StatusInternalServerError)
			return
		}
		if r.Header.Get(authHeader) != secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
