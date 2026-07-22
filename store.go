package oauth2

import "context"

type (
	// ClientStore the client information storage interface
	ClientStore interface {
		// according to the ID for the client information
		GetByID(ctx context.Context, id string) (ClientInfo, error)

		// NOTE
		// Remove a client if needed
		RemoveByID(id string) (err error)

		// NOTE
		// Add or update a client jwt(specific to svc clients)
		UpsertClientJWToken(ctx context.Context, id, JWToken string) (err error)
	}

	// TokenStore the token information storage interface
	TokenStore interface {
		// create and store the new token information
		Create(ctx context.Context, info TokenInfo) error

		// delete the authorization code
		RemoveByCode(ctx context.Context, code string) error

		// NOTE
		// use the serviceName to delete all entries associated to it
		RemoveByService(ctx context.Context, svcName string) error

		// use the authorization code for token information data
		GetByCode(ctx context.Context, code string) (TokenInfo, error)
	}
)
