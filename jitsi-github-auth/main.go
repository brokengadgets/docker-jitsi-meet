package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

type config struct {
	// GitHub App OAuth credentials
	GitHubClientID     string
	GitHubClientSecret string

	// GitHub org membership requirement (optional)
	GitHubOrg string

	// Jitsi JWT signing
	JWTAppID     string
	JWTAppSecret string
	JWTAudience  string

	// XMPP domain used as the JWT "sub" claim
	XMPPDomain string

	// Where to redirect after successful auth (the Jitsi Meet web UI)
	// The room name will be appended as a path segment.
	JitsiBaseURL string

	// Listen address
	ListenAddr string
}

func loadConfig() config {
	return config{
		GitHubClientID:     requireEnv("GITHUB_CLIENT_ID"),
		GitHubClientSecret: requireEnv("GITHUB_CLIENT_SECRET"),
		GitHubOrg:          os.Getenv("GITHUB_ORG"),
		JWTAppID:           requireEnv("JWT_APP_ID"),
		JWTAppSecret:       requireEnv("JWT_APP_SECRET"),
		JWTAudience:        envOrDefault("JWT_AUDIENCE", "jitsi"),
		XMPPDomain:         requireEnv("XMPP_DOMAIN"),
		JitsiBaseURL:       envOrDefault("JITSI_BASE_URL", "https://meet.example.com"),
		ListenAddr:         envOrDefault("LISTEN_ADDR", ":9090"),
	}
}

func requireEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		log.Fatalf("required environment variable %s is not set", key)
	}
	return v
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// stateStore holds pending OAuth states with expiry. Protected by mutex.
type stateStore struct {
	mu     sync.Mutex
	states map[string]stateEntry
}

type stateEntry struct {
	room    string
	expires time.Time
}

func newStateStore() *stateStore {
	s := &stateStore{states: make(map[string]stateEntry)}
	go s.cleanup()
	return s
}

func (s *stateStore) create(room string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("failed to generate random state: %v", err)
	}
	state := hex.EncodeToString(b)
	s.mu.Lock()
	s.states[state] = stateEntry{room: room, expires: time.Now().Add(10 * time.Minute)}
	s.mu.Unlock()
	return state
}

func (s *stateStore) consume(state string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.states[state]
	if !ok || time.Now().After(entry.expires) {
		delete(s.states, state)
		return "", false
	}
	delete(s.states, state)
	return entry.room, true
}

func (s *stateStore) cleanup() {
	for {
		time.Sleep(time.Minute)
		s.mu.Lock()
		now := time.Now()
		for k, v := range s.states {
			if now.After(v.expires) {
				delete(s.states, k)
			}
		}
		s.mu.Unlock()
	}
}

// GitHub API types
type githubUser struct {
	Login     string `json:"login"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	AvatarURL string `json:"avatar_url"`
	ID        int64  `json:"id"`
}

func main() {
	cfg := loadConfig()
	states := newStateStore()

	mux := http.NewServeMux()

	// Health check
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})

	// Step 1: Jitsi redirects here with ?room=<room_name>
	// We redirect to GitHub OAuth authorization.
	mux.HandleFunc("GET /auth/github", func(w http.ResponseWriter, r *http.Request) {
		room := r.URL.Query().Get("room")
		if room == "" {
			room = "*"
		}
		state := states.create(room)

		params := url.Values{
			"client_id":    {cfg.GitHubClientID},
			"redirect_uri": {callbackURL(r, "/auth/github/callback")},
			"state":        {state},
			"scope":        {"read:org user:email"},
		}

		http.Redirect(w, r, "https://github.com/login/oauth/authorize?"+params.Encode(), http.StatusFound)
	})

	// Step 2: GitHub redirects back here with ?code=<code>&state=<state>
	mux.HandleFunc("GET /auth/github/callback", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		state := r.URL.Query().Get("state")

		if code == "" || state == "" {
			http.Error(w, "missing code or state", http.StatusBadRequest)
			return
		}

		room, ok := states.consume(state)
		if !ok {
			http.Error(w, "invalid or expired state", http.StatusBadRequest)
			return
		}

		// Exchange code for access token
		accessToken, err := exchangeCode(cfg, code)
		if err != nil {
			log.Printf("token exchange failed: %v", err)
			http.Error(w, "authentication failed", http.StatusInternalServerError)
			return
		}

		// Fetch GitHub user info
		user, err := fetchUser(accessToken)
		if err != nil {
			log.Printf("failed to fetch user: %v", err)
			http.Error(w, "failed to fetch user info", http.StatusInternalServerError)
			return
		}

		// Check org membership if configured
		if cfg.GitHubOrg != "" {
			member, err := checkOrgMembership(accessToken, cfg.GitHubOrg)
			if err != nil {
				log.Printf("org membership check failed for %s: %v", user.Login, err)
				http.Error(w, "failed to verify organization membership", http.StatusInternalServerError)
				return
			}
			if !member {
				log.Printf("user %s is not a member of org %s", user.Login, cfg.GitHubOrg)
				http.Error(w, "you are not a member of the required organization", http.StatusForbidden)
				return
			}
		}

		// Issue Jitsi JWT
		token, err := issueJitsiJWT(cfg, user, room)
		if err != nil {
			log.Printf("failed to issue JWT for %s: %v", user.Login, err)
			http.Error(w, "failed to issue token", http.StatusInternalServerError)
			return
		}

		// Redirect back to Jitsi with the token
		redirectURL := fmt.Sprintf("%s/%s?jwt=%s", strings.TrimRight(cfg.JitsiBaseURL, "/"), url.PathEscape(room), url.QueryEscape(token))
		http.Redirect(w, r, redirectURL, http.StatusFound)
	})

	log.Printf("jitsi-github-auth listening on %s", cfg.ListenAddr)
	if err := http.ListenAndServe(cfg.ListenAddr, mux); err != nil {
		log.Fatal(err)
	}
}

func callbackURL(r *http.Request, path string) string {
	scheme := "https"
	if r.TLS == nil {
		if fwd := r.Header.Get("X-Forwarded-Proto"); fwd != "" {
			scheme = fwd
		} else {
			scheme = "http"
		}
	}
	return fmt.Sprintf("%s://%s%s", scheme, r.Host, path)
}

func exchangeCode(cfg config, code string) (string, error) {
	data := url.Values{
		"client_id":     {cfg.GitHubClientID},
		"client_secret": {cfg.GitHubClientSecret},
		"code":          {code},
	}

	req, err := http.NewRequest("POST", "https://github.com/login/oauth/access_token", strings.NewReader(data.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading token response: %w", err)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("parsing token response: %w", err)
	}

	if tokenResp.Error != "" {
		return "", fmt.Errorf("github oauth error: %s: %s", tokenResp.Error, tokenResp.ErrorDesc)
	}
	if tokenResp.AccessToken == "" {
		return "", fmt.Errorf("empty access token in response")
	}

	return tokenResp.AccessToken, nil
}

func fetchUser(token string) (*githubUser, error) {
	req, err := http.NewRequest("GET", "https://api.github.com/user", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("user request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("github API returned %d: %s", resp.StatusCode, body)
	}

	var user githubUser
	if err := json.NewDecoder(resp.Body).Decode(&user); err != nil {
		return nil, fmt.Errorf("parsing user response: %w", err)
	}

	// Use login as display name fallback
	if user.Name == "" {
		user.Name = user.Login
	}

	return &user, nil
}

func checkOrgMembership(token, org string) (bool, error) {
	req, err := http.NewRequest("GET", fmt.Sprintf("https://api.github.com/user/memberships/orgs/%s", url.PathEscape(org)), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("org membership request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		return true, nil
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
		return false, nil
	}

	body, _ := io.ReadAll(resp.Body)
	return false, fmt.Errorf("unexpected status %d: %s", resp.StatusCode, body)
}

func issueJitsiJWT(cfg config, user *githubUser, room string) (string, error) {
	now := time.Now()

	claims := jwt.MapClaims{
		"iss": cfg.JWTAppID,
		"sub": cfg.XMPPDomain,
		"aud": cfg.JWTAudience,
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(24 * time.Hour).Unix(),
		"room": room,
		"context": map[string]interface{}{
			"user": map[string]interface{}{
				"id":     fmt.Sprintf("github:%d", user.ID),
				"name":   user.Name,
				"email":  user.Email,
				"avatar": user.AvatarURL,
			},
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(cfg.JWTAppSecret))
}
