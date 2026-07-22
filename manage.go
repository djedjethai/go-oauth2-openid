package oauth2

import (
	"context"
	// "github.com/go-oauth2/oauth2/v4"
	"net/http"
	"time"
)

// TokenGenerateRequest provide to generate the token request parameters
type TokenGenerateRequest struct {
	ClientID            string
	ClientSecret        string
	UserID              string
	UserEmail           string
	UserPassword        string
	UserPath            string
	RedirectURI         string
	Scope               string
	Role                string
	Code                string
	CodeChallenge       string
	CodeChallengeMethod CodeChallengeMethod
	Refresh             string
	CodeVerifier        string
	AccessTokenExp      time.Duration
	Request             *http.Request
}

// Manager authorization management interface
type Manager interface {
	// get the client information
	GetClient(ctx context.Context, clientID string) (cli ClientInfo, err error)

	// generate the authorization token(code)
	GenerateAuthToken(ctx context.Context, rt ResponseType, tgr *TokenGenerateRequest) (authToken TokenInfo, err error)

	// generate the access token
	GenerateAccessToken(ctx context.Context, gt GrantType, tgr *TokenGenerateRequest) (accessToken TokenInfo, err error)

	CreateJWTAccessGenerate(keyID string, secretKey []byte, signInMethod ...string) JWTAccessGenerate

	DeleteAuthorizationCode(ctx context.Context, code string) error

	RefreshOpenidJWToken(ctx context.Context, isRefresh bool, role string, data map[string]interface{}, jwtAG JWTAccessGenerate) (string, string, error)

	// use the Authorize code to get the datas
	GetByCode(ctx context.Context, code string) (TokenInfo, error)

	// UpsertJWTClient upsert a jwtoken to the client
	UpsertClientJWToken(ctx context.Context, id, JWToken string) error
}
