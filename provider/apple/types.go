package apple

type Config struct {
	TeamID      string // e.g. 9X9ABC1234
	KeyID       string // from the key in Apple Dev portal
	ClientID    string // your Service ID (e.g. com.scytheralpha.sageai.web)
	RedirectURL string
	// Private key material (ES256). You can pass the PEM as []byte or load from file.
	PrivateKeyPEM []byte
	// Optional: default scopes — Apple is odd; you usually request on first consent.
	Scopes []string // "name email"
}

type UserInfo struct {
	// Apple doesn't expose a classic userinfo endpoint. You extract claims from id_token:
	Sub   string `json:"sub"`
	Email string `json:"email,omitempty"`
	// ... Apple returns email in id_token; name only on first auth via form POST to callback.
}
