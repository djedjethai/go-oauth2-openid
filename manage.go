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

	// refreshing an access token
	// RefreshAccessToken(ctx context.Context, tgr *TokenGenerateRequest) (accessToken TokenInfo, err error)

	// use the access token to delete the token information
	// RemoveAccessToken(ctx context.Context, access string) (err error)

	// use the refresh token to delete the token information
	// RemoveRefreshToken(ctx context.Context, refresh string) (err error)

	// according to the access token for corresponding token information
	// LoadAccessToken(ctx context.Context, access string) (ti TokenInfo, err error)

	// according to the refresh token for corresponding token information
	// LoadRefreshToken(ctx context.Context, refresh string) (ti TokenInfo, err error)

	CreateJWTAccessGenerate(keyID string, secretKey []byte, signInMethod ...string) JWTAccessGenerate

	DeleteAuthorizationCode(ctx context.Context, code string) error

	RefreshOpenidJWToken(ctx context.Context, isRefresh bool, role string, data map[string]interface{}, jwtAG JWTAccessGenerate) (string, string, error)

	// RefreshTokens refresh access and refresh JWT tokens
	// RefreshTokens(ctx context.Context, refresh string) (TokenInfo, error)

	// use the authorisationCode token to delete all the tokens information
	// RemoveAllTokensByCodeToken(ctx context.Context, code string) error

	// use the access token to delete all the tokens information
	// RemoveAllTokensByAccessToken(ctx context.Context, access string) (err error)

	// use the refresh token to delete all the tokens information
	// RemoveAllTokensByRefreshToken(ctx context.Context, refresh string) (err error)

	// use the serviceName to delete all entries associated to it
	// RemoveByService(ctx context.Context, svcName string) error

	// use the Authorize code to get the datas
	GetByCode(ctx context.Context, code string) (TokenInfo, error)

	// UpsertJWTClient upsert a jwtoken to the client
	UpsertClientJWToken(ctx context.Context, id, JWToken string) error
}
