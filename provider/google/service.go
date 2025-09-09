package google

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/1Mr-Newton/authkit/httpx"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/idtoken"
)

type service struct{ cfg *oauth2.Config }

func New(c Config) Service {
	if len(c.Scopes) == 0 {
		c.Scopes = []string{"openid", "email", "profile"}
	}
	return &service{cfg: &oauth2.Config{
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		RedirectURL:  c.RedirectURL,
		Scopes:       c.Scopes,
		Endpoint:     google.Endpoint,
	}}
}

func (s *service) AuthURL(state, codeChallenge string, opts map[string]string) string {
	// Standard extras
	extras := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	}
	// Useful defaults
	extras = append(extras,
		oauth2.SetAuthURLParam("access_type", "offline"),
		oauth2.SetAuthURLParam("include_granted_scopes", "true"),
	)
	// Caller-specified extras
	for k, v := range opts {
		extras = append(extras, oauth2.SetAuthURLParam(k, v))
	}
	return s.cfg.AuthCodeURL(state, extras...)
}

func (s *service) ExchangeWithPKCE(ctx context.Context, code, codeVerifier string) (*oauth2.Token, error) {
	ctx = httpx.ContextWithClient(ctx)
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.cfg.RedirectURL)
	form.Set("client_id", s.cfg.ClientID)
	form.Set("client_secret", s.cfg.ClientSecret)
	form.Set("code_verifier", codeVerifier)

	req, _ := http.NewRequestWithContext(ctx, "POST", "https://oauth2.googleapis.com/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpx.ClientFromContext(ctx).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("google token: %s", string(b))
	}
	var t oauth2.Token
	_ = json.NewDecoder(resp.Body).Decode(&t)
	return &t, nil
}

func (s *service) Refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	ctx = httpx.ContextWithClient(ctx)
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", s.cfg.ClientID)
	form.Set("client_secret", s.cfg.ClientSecret)

	req, _ := http.NewRequestWithContext(ctx, "POST", "https://oauth2.googleapis.com/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpx.ClientFromContext(ctx).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("google refresh: %s", b)
	}
	var t oauth2.Token
	_ = json.NewDecoder(resp.Body).Decode(&t)
	return &t, nil
}

func (s *service) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	ctx = httpx.ContextWithClient(ctx)
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://openidconnect.googleapis.com/v1/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := httpx.ClientFromContext(ctx).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("userinfo: %s", b)
	}
	var ui UserInfo
	_ = json.NewDecoder(resp.Body).Decode(&ui)
	return &ui, nil
}

func (s *service) VerifyID(ctx context.Context, idTok, audience string) (*idtoken.Payload, error) {
	ctx = httpx.ContextWithClient(ctx)
	if audience == "" {
		audience = s.cfg.ClientID
	}
	return idtoken.Validate(ctx, idTok, audience)
}
