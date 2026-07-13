package generates

import (
	"context"
	"encoding/base64"
	// "fmt"
	"strings"
	"time"

	oauth2 "github.com/djedjethai/go-oauth2-openid"
	"github.com/djedjethai/go-oauth2-openid/errors"
	"github.com/golang-jwt/jwt"
	"github.com/google/uuid"
)

// JWTAccessClaims jwt claims
type JWTAccessClaims struct {
	jwt.StandardClaims
	UserInfo oauth2.OpenidInfo `json:"openidInfo"`
	// AccessToken  string            `json:"accessToken"`
	// RefreshToken string            `json:"refreshToken"`
}

// Valid claims verification
func (a *JWTAccessClaims) Valid() error {
	if time.Unix(a.ExpiresAt, 0).Before(time.Now()) {
		// if a.ExpiresAt < oneMonthAgo {
		return errors.ErrInvalidAccessToken
	}
	return nil
}

// JWTAccessGenerate generate the jwt access token
type JWTAccessGenerate struct {
	signedKeyID  string // identifiant refering to the SignedKey
	signedKey    []byte // secret key
	signedMethod jwt.SigningMethod
}

func NewDefaultJWTAccessGenerate() *JWTAccessGenerate {
	return &JWTAccessGenerate{}

}

func (a *JWTAccessGenerate) CreateJWTAccessGenerate(kid string, key []byte, meth ...string) oauth2.JWTAccessGenerate {
	// NOTE refresh token with other methods are not implemented so stick on that first
	na := &JWTAccessGenerate{}

	method := getSignInMethod(meth[0])
	if len(meth) == 0 || method == nil || meth[0][:2] != "HS" {
		method = jwt.SigningMethodHS256
	}
	na.signedKeyID = kid
	na.signedKey = key
	na.signedMethod = method

	return na
}

// NOTE Token based on the UUID generated token
// return an accesJWT and a refresh if isGenRefresh is true
func (a *JWTAccessGenerate) GenerateOpenidJWToken(ctx context.Context, ti oauth2.TokenInfo, isGenRefresh bool, ui oauth2.OpenidInfo) (string, string, error) {

	if scope := ti.GetScope(); scope != "" {
		ui["scope"] = scope
	}

	if role := ti.GetRole(); role != "" {
		ui["role"] = role
	}

	claims := &JWTAccessClaims{
		StandardClaims: jwt.StandardClaims{
			Audience:  ti.GetClientID(),
			Subject:   ti.GetUserID(),
			ExpiresAt: ti.GetAccessCreateAt().Add(ti.GetAccessExpiresIn()).Unix(),
			// ExpiresAt: time.Now().Unix(),
		},
		UserInfo: ui,
		// AccessToken:  ti.GetAccess(),
		// RefreshToken: ti.GetRefresh(),
	}

	token := jwt.NewWithClaims(a.signedMethod, claims)
	if a.signedKeyID != "" {
		token.Header["kid"] = a.signedKeyID
	}
	var key interface{}
	if a.isEs() {
		v, err := jwt.ParseECPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else if a.isRsOrPS() {
		v, err := jwt.ParseRSAPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else if a.isHs() {
		key = a.signedKey
	} else if a.isEd() {
		v, err := jwt.ParseEdPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else {
		return "", "", errors.New("unsupported sign method")
	}

	access, err := token.SignedString(key)
	if err != nil {
		return "", "", err
	}
	refresh := ""

	// generate a refresh JWT
	if isGenRefresh {
		claims.StandardClaims.ExpiresAt = ti.GetAccessCreateAt().Add(ti.GetRefreshExpiresIn()).Unix()
		token = jwt.NewWithClaims(a.signedMethod, claims)
		if a.signedKeyID != "" {
			token.Header["kid"] = a.signedKeyID
		}

		refresh, err = token.SignedString(key)
		if err != nil {
			return "", "", err
		}
	}

	return access, refresh, nil
}

// RefreshOpenidJWToken refresh the token solely based on the previous jwt
func (a *JWTAccessGenerate) RefreshOpenidJWToken(ctx context.Context, isGenRefresh bool, role string, ui oauth2.OpenidInfo, tokenConfig oauth2.IConfig, APIserverConfig oauth2.IConfig) (string, string, error) {

	openidInfo, ok := ui["openidInfo"].(map[string]interface{})
	if !ok {
		return "", "", errors.ErrInvalidRequest
	}

	// set duration for user
	var newExp = time.Now().Add(tokenConfig.GetAccessTokenExp()).Unix()

	// if not a user set for the APIserver
	if role == "APIserver" {
		newExp = time.Now().Add(APIserverConfig.GetAccessTokenExp()).Unix()
	}

	claims := &JWTAccessClaims{
		StandardClaims: jwt.StandardClaims{
			Audience:  ui["aud"].(string),
			Subject:   ui["sub"].(string),
			ExpiresAt: newExp,
		},
		UserInfo: openidInfo,
	}

	token := jwt.NewWithClaims(a.signedMethod, claims)
	if a.signedKeyID != "" {
		token.Header["kid"] = a.signedKeyID
	}
	var key interface{}
	if a.isEs() {
		v, err := jwt.ParseECPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else if a.isRsOrPS() {
		v, err := jwt.ParseRSAPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else if a.isHs() {
		key = a.signedKey
	} else if a.isEd() {
		v, err := jwt.ParseEdPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else {
		return "", "", errors.New("unsupported sign method")
	}

	access, err := token.SignedString(key)
	if err != nil {
		return "", "", err
	}

	refresh := ""

	// generate a refresh JWT
	if isGenRefresh {
		// set refreshToken expiration for user
		claims.StandardClaims.ExpiresAt = time.Now().Add(tokenConfig.GetRefreshTokenExp()).Unix()
		// set refreshToken expiration for APIserver
		if role == "APIserver" {
			claims.StandardClaims.ExpiresAt = time.Now().Add(APIserverConfig.GetRefreshTokenExp()).Unix()
		}

		token = jwt.NewWithClaims(a.signedMethod, claims)
		if a.signedKeyID != "" {
			token.Header["kid"] = a.signedKeyID
		}

		refresh, err = token.SignedString(key)
		if err != nil {
			return "", "", err
		}
	}

	return access, refresh, nil
}

// TODO that works only for token of type HS, implement others
func (a *JWTAccessGenerate) ValidOpenidJWToken(ctx context.Context, tokenString string) error {
	if a.isHs() {

		var secretKey = a.signedKey

		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			claims := token.Claims.(jwt.MapClaims)
			err := claims.Valid()
			if err != nil {
				// Check if the error is due to token expiration
				if ve, ok := err.(*jwt.ValidationError); ok && ve.Errors == jwt.ValidationErrorExpired {

					return nil, errors.ErrExpiredJWToken
				}

				return nil, err
			}

			return secretKey, nil
		})
		if err != nil {
			if err.Error() == "token contains an invalid number of segments" ||
				err.Error() == "signature is invalid" {
				return errors.ErrInvalidJWToken
			}
			return err
		}

		if token.Valid {
			return nil
		} else {
			return errors.ErrInvalidJWToken
		}
	}
	return errors.ErrInvalidJWToken
}

// GetdataOpenidJWToken return the user's data stored into the JWT
func (a *JWTAccessGenerate) GetdataOpenidJWToken(ctx context.Context, tokenString string) (map[string]interface{}, error) {

	data := make(map[string]interface{})
	if a.isHs() {

		var secretKey = a.signedKey

		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			claims := token.Claims.(jwt.MapClaims)
			err := claims.Valid()
			if err != nil {
				// Check if the error is due to token expiration
				if ve, ok := err.(*jwt.ValidationError); ok && ve.Errors == jwt.ValidationErrorExpired {

					return nil, errors.ErrExpiredJWToken
				}

				return nil, err
			}

			return secretKey, nil
		})
		if err != nil {
			if err.Error() == "token contains an invalid number of segments" ||
				err.Error() == "signature is invalid" {
				return nil, errors.ErrInvalidJWToken
			}
			return nil, err
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			return data, errors.ErrInvalidJWToken
		}

		// // original code
		// if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		// 	// Access openidInfo claims
		// 	data["sub"] = claims["sub"]
		// 	if openidInfo, ok := claims["openidInfo"].(map[string]interface{}); ok {
		// 		for k, v := range openidInfo {
		// 			data[k] = v
		// 		}
		// 	}
		// } else {
		// 	return data, errors.ErrInvalidJWToken
		// }

		return claims, nil
	}

	return data, errors.ErrInvalidJWToken
}

// GetdataOpenidJWToken return the user's data stored into the JWT
// the diff with GetdataOpenidJWToken() is that the jwt expiration does not matter
func (a *JWTAccessGenerate) GetdataAdminOpenidJWToken(ctx context.Context, tokenString string) (map[string]interface{}, error) {

	data := make(map[string]interface{})
	if a.isHs() {

		var secretKey = a.signedKey

		token, _ := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			return secretKey, nil
		})

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			return data, errors.ErrInvalidJWToken
		}

		return claims, nil
	}

	return data, errors.ErrInvalidJWToken

	// NOTE original Func---------------------------------------------------
	// data := make(map[string]interface{})
	// if a.isHs() {

	// 	var secretKey = a.signedKey

	// 	token, _ := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
	// 		return secretKey, nil
	// 	})

	// 	if claims, ok := token.Claims.(jwt.MapClaims); ok {
	// 		// TODO here must return all datas (full claims)........................
	// 		fmt.Println("go-oauth2-openid----------------------------------------------------jwt_access.go-------------------GetdataAdminOpenidJWToken----claims is: ", claims)

	// 		// Access openidInfo claims
	// 		data["sub"] = claims["sub"]
	// 		if openidInfo, ok := claims["openidInfo"].(map[string]interface{}); ok {
	// 			for k, v := range openidInfo {
	// 				data[k] = v
	// 			}
	// 		}
	// 	} else {
	// 		return data, errors.ErrInvalidJWToken
	// 	}

	// 	return data, nil
	// }

	// return data, errors.ErrInvalidJWToken
	// --------------------------------------------------------------------
}

func (a *JWTAccessGenerate) isEs() bool {
	return strings.HasPrefix(a.signedMethod.Alg(), "ES")
}

func (a *JWTAccessGenerate) isRsOrPS() bool {
	isRs := strings.HasPrefix(a.signedMethod.Alg(), "RS")
	isPs := strings.HasPrefix(a.signedMethod.Alg(), "PS")
	return isRs || isPs
}

func (a *JWTAccessGenerate) isHs() bool {
	return strings.HasPrefix(a.signedMethod.Alg(), "HS")
}

func (a *JWTAccessGenerate) isEd() bool {
	return strings.HasPrefix(a.signedMethod.Alg(), "Ed")
}

// Token based on the UUID generated token
func (a *JWTAccessGenerate) Token(ctx context.Context, data *oauth2.GenerateBasic, isGenRefresh bool) (string, string, error) {
	claims := &JWTAccessClaims{
		StandardClaims: jwt.StandardClaims{
			Audience:  data.Client.GetID(),
			Subject:   data.UserID,
			ExpiresAt: data.TokenInfo.GetAccessCreateAt().Add(data.TokenInfo.GetAccessExpiresIn()).Unix(),
		},
	}

	token := jwt.NewWithClaims(a.signedMethod, claims)
	if a.signedKeyID != "" {
		token.Header["kid"] = a.signedKeyID
	}
	var key interface{}
	if a.isEs() {
		v, err := jwt.ParseECPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else if a.isRsOrPS() {
		v, err := jwt.ParseRSAPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else if a.isHs() {
		key = a.signedKey
	} else if a.isEd() {
		v, err := jwt.ParseEdPrivateKeyFromPEM(a.signedKey)
		if err != nil {
			return "", "", err
		}
		key = v
	} else {
		return "", "", errors.New("unsupported sign method")
	}

	access, err := token.SignedString(key)
	if err != nil {
		return "", "", err
	}
	refresh := ""

	if isGenRefresh {
		t := uuid.NewSHA1(uuid.Must(uuid.NewRandom()), []byte(access)).String()
		refresh = base64.URLEncoding.EncodeToString([]byte(t))
		refresh = strings.ToUpper(strings.TrimRight(refresh, "="))
	}

	return access, refresh, nil
}

func getSignInMethod(sm string) jwt.SigningMethod {
	switch sm {
	case "HS256":
		return jwt.SigningMethodHS256
	case "HS384":
		return jwt.SigningMethodHS384
	case "HS512":
		return jwt.SigningMethodHS512
	case "RS256":
		return jwt.SigningMethodRS256
	case "RS384":
		return jwt.SigningMethodRS384
	case "RS512":
		return jwt.SigningMethodRS512
	case "ES256":
		return jwt.SigningMethodHS256
	case "ES384":
		return jwt.SigningMethodES384
	case "ES512":
		return jwt.SigningMethodES512
	case "PS256":
		return jwt.SigningMethodPS256
	case "PS384":
		return jwt.SigningMethodPS384
	case "PS512":
		return jwt.SigningMethodPS512
	case "EdDsa":
		return jwt.SigningMethodEdDSA
	default:
		return nil
	}
}

// // GetOauthTokensFromOpenidJWToken ... ?
// func (a *JWTAccessGenerate) GetOauthTokensFromOpenidJWToken(ctx context.Context, tokenString string) (oauth2.OpenidInfo, string, string, error) {
//
// 	var token *jwt.Token
// 	if a.isHs() {
// 		var secretKey = a.signedKey
// 		var err error
// 		token, err = jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
// 			return secretKey, nil
// 		})
// 		if err != nil {
// 			return nil, "", "", err
// 		}
// 		fmt.Println(token)
// 	} else {
// 		return nil, "", "", errors.ErrAccessDenied
// 	}
//
// 	claims := token.Claims.(jwt.MapClaims)
//
// 	return oauth2.OpenidInfo(claims["openidInfo"].(map[string]interface{})), claims["accessToken"].(string), claims["refreshToken"].(string), nil
// }

// // GetTokensOpenidJWToken return the accessToken and refresh Token
// func (a *JWTAccessGenerate) GetTokensOpenidJWToken(ctx context.Context, tokenString string) (error, map[string]interface{}) {
// 	data := make(map[string]interface{})
// 	if a.isHs() {
// 		var secretKey = a.signedKey
//
// 		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
// 			claims := token.Claims.(jwt.MapClaims)
// 			err := claims.Valid()
// 			if err != nil {
// 				return nil, errors.ErrExpiredJWToken
// 			}
//
// 			return secretKey, nil
// 		})
// 		if err != nil {
// 			return errors.ErrInvalidJWToken, data
// 		}
//
// 		// Check if the token is valid
// 		if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
// 			// Access openidInfo claims
// 			data["accessToken"] = claims["accessToken"]
// 			data["refreshToken"] = claims["refreshToken"]
// 		} else {
// 			return errors.ErrInvalidJWToken, data
// 		}
//
// 		return nil, data
// 	}
//
// 	return errors.ErrInvalidJWToken, data
// }

// // NOTE NewJWTAccessGenerate create to generate the jwt access token instance
// func NewJWTAccessGenerateWithStringMethod(kid string, key []byte, method string) *JWTAccessGenerate {
// 	sm := getSignInMethod(method)
// 	if sm == nil {
// 		return nil
// 	}
// 	log.Println("jwt_access.go NewJWTAccessGenerate kid: ", kid)
// 	log.Println("jwt_access.go NewJWTAccessGenerate key: ", key)
// 	return &JWTAccessGenerate{
// 		SignedKeyID:  kid,
// 		SignedKey:    key,
// 		SignedMethod: sm,
// 	}
// }

// func (a *JWTAccessGenerate) ClaimProvider(ctx context.Context, data oauth2.GenerateBasic) *JWTAccessClaims {
// 	return &JWTAccessClaims{
// 		StandardClaims: jwt.StandardClaims{
// 			Audience:  data.Client.GetID(),
// 			Subject:   data.UserID,
// 			ExpiresAt: data.TokenInfo.GetAccessCreateAt().Add(data.TokenInfo.GetAccessExpiresIn()).Unix(),
// 		},
// 	}
//
// }
//
// func (a *JWTAccessGenerate) AddOpenidToClaim(claims *JWTAccessClaims, ti oauth2.TokenInfo, userInfo interface{}, isGenRefresh bool) (string, string, error) {
// 	userInfoTyped, ok := userInfo.(UserInfo)
// 	if !ok {
// 		fmt.Println("userInfo is not of type UserInfo")
// 		return "", "", errors.ErrInvalidRequest
// 	}
//
// 	// Set the fields in JWTAccessClaims from userInfoTyped
// 	claims.Name = userInfoTyped.Name
// 	claims.Email = userInfoTyped.Email
// 	claims.Role = userInfoTyped.Role
//
// 	claims.AccessToken = ti.GetAccess()
// 	claims.RefreshToken = ti.GetRefresh()
//
// 	token := jwt.NewWithClaims(a.SignedMethod, claims)
// 	if a.SignedKeyID != "" {
// 		token.Header["kid"] = a.SignedKeyID
// 	}
// 	var key interface{}
// 	if a.isEs() {
// 		v, err := jwt.ParseECPrivateKeyFromPEM(a.SignedKey)
// 		if err != nil {
// 			return "", "", err
// 		}
// 		key = v
// 	} else if a.isRsOrPS() {
// 		v, err := jwt.ParseRSAPrivateKeyFromPEM(a.SignedKey)
// 		if err != nil {
// 			return "", "", err
// 		}
// 		key = v
// 	} else if a.isHs() {
// 		key = a.SignedKey
// 	} else if a.isEd() {
// 		v, err := jwt.ParseEdPrivateKeyFromPEM(a.SignedKey)
// 		if err != nil {
// 			return "", "", err
// 		}
// 		key = v
// 	} else {
// 		return "", "", errors.New("unsupported sign method")
// 	}
//
// 	access, err := token.SignedString(key)
// 	if err != nil {
// 		return "", "", err
// 	}
// 	refresh := ""
//
// 	if isGenRefresh {
// 		t := uuid.NewSHA1(uuid.Must(uuid.NewRandom()), []byte(access)).String()
// 		refresh = base64.URLEncoding.EncodeToString([]byte(t))
// 		refresh = strings.ToUpper(strings.TrimRight(refresh, "="))
// 	}
//
// 	return access, refresh, nil
//
// }
//
