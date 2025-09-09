package apple

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/1Mr-Newton/authkit/httpx"
	"github.com/golang-jwt/jwt/v5"
)

type Service interface {
	AuthURL(state, codeChallenge string, opts map[string]string) string
	ExchangeWithPKCE(ctx context.Context, code, codeVerifier string) (*TokenResponse, error)
	Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error)
	VerifyID(ctx context.Context, idToken string) (*jwt.MapClaims, error)
}

type service struct {
	cfg Config
}

func New(c Config) Service { return &service{cfg: c} }

func (s *service) AuthURL(state, codeChallenge string, opts map[string]string) string {
	// Apple “web” authorize endpoint:
	// https://appleid.apple.com/auth/authorize?response_type=code&response_mode=form_post
	v := url.Values{}
	v.Set("response_type", "code")
	v.Set("response_mode", "form_post")
	v.Set("client_id", s.cfg.ClientID)
	v.Set("redirect_uri", s.cfg.RedirectURL)
	v.Set("state", state)
	if codeChallenge != "" {
		v.Set("code_challenge", codeChallenge)
		v.Set("code_challenge_method", "S256")
	}
	// scope is optional and primarily on first consent
	if len(s.cfg.Scopes) > 0 {
		v.Set("scope", strings.Join(s.cfg.Scopes, " "))
	}
	for k, val := range opts {
		v.Set(k, val)
	} // e.g., UI locales
	return "https://appleid.apple.com/auth/authorize?" + v.Encode()
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IdToken      string `json:"id_token"`
}

func (s *service) ExchangeWithPKCE(ctx context.Context, code, codeVerifier string) (*TokenResponse, error) {
	ctx = httpx.ContextWithClient(ctx)
	secret, err := BuildClientSecret(s.cfg.TeamID, s.cfg.KeyID, s.cfg.ClientID, s.cfg.PrivateKeyPEM, 10*time.Minute)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.cfg.RedirectURL)
	form.Set("client_id", s.cfg.ClientID)
	form.Set("client_secret", secret)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	req, _ := http.NewRequestWithContext(ctx, "POST", "https://appleid.apple.com/auth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpx.ClientFromContext(ctx).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("apple token: %s", b)
	}

	var t TokenResponse
	_ = json.NewDecoder(resp.Body).Decode(&t)
	return &t, nil
}

func (s *service) Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	ctx = httpx.ContextWithClient(ctx)
	secret, err := BuildClientSecret(s.cfg.TeamID, s.cfg.KeyID, s.cfg.ClientID, s.cfg.PrivateKeyPEM, 10*time.Minute)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", s.cfg.ClientID)
	form.Set("client_secret", secret)

	req, _ := http.NewRequestWithContext(ctx, "POST", "https://appleid.apple.com/auth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpx.ClientFromContext(ctx).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("apple refresh: %s", b)
	}

	var t TokenResponse
	_ = json.NewDecoder(resp.Body).Decode(&t)
	return &t, nil
}

func (s *service) VerifyID(ctx context.Context, idTok string) (*jwt.MapClaims, error) {
	// For production: fetch Apple JWKS and validate; for brevity you can rely on a helper in oidc/.
	// Here we just parse claims without verifying signature (not recommended for prod).
	parser := jwt.Parser{}
	tok, _, err := parser.ParseUnverified(idTok, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}
	if claims, ok := tok.Claims.(jwt.MapClaims); ok {
		return &claims, nil
	}
	return nil, fmt.Errorf("invalid token claims")
}
