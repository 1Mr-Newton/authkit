package google

import (
	"context"

	"golang.org/x/oauth2"
	"google.golang.org/api/idtoken"
)

type Config struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string // default: openid email profile
}

type UserInfo struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	GivenName     string `json:"given_name"`
	FamilyName    string `json:"family_name"`
	Picture       string `json:"picture"`
	Locale        string `json:"locale"`
}

type Service interface {
	AuthURL(state, codeChallenge string, opts map[string]string) string
	ExchangeWithPKCE(ctx context.Context, code, codeVerifier string) (*oauth2.Token, error)
	Refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error)
	UserInfo(ctx context.Context, accessToken string) (*UserInfo, error)
	VerifyID(ctx context.Context, idToken, audience string) (*idtoken.Payload, error)
}
