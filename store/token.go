package store

import (
	"context"
	"encoding/json"
	"time"

	oauth2 "github.com/djedjethai/go-oauth2-openid"
	// "github.com/djedjethai/go-oauth2-openid/errors"
	"github.com/djedjethai/go-oauth2-openid/models"
	"github.com/google/uuid"
	"github.com/tidwall/buntdb"
)

// NewMemoryTokenStore create a token store instance based on memory
func NewMemoryTokenStore() (oauth2.TokenStore, error) {
	return NewFileTokenStore(":memory:")
}

// NewFileTokenStore create a token store instance based on file
func NewFileTokenStore(filename string) (oauth2.TokenStore, error) {
	db, err := buntdb.Open(filename)
	if err != nil {
		return nil, err
	}
	return &TokenStore{db: db}, nil
}

// TokenStore token storage based on buntdb(https://github.com/tidwall/buntdb)
type TokenStore struct {
	db *buntdb.DB
}

type BasicData struct {
	Service string `json:"service"`
	Jv      string `json:"jv"`
}

// Create create and store the new token information
func (ts *TokenStore) Create(ctx context.Context, info oauth2.TokenInfo) error {
	ct := time.Now()
	jv, err := json.Marshal(info)
	if err != nil {
		return err
	}

	cid := info.GetClientID()
	uid := info.GetUserID()
	var svcName = ""
	if cid != "" {
		svcName = cid
	}
	if uid != "" {
		svcName = uid
	}
	bd := BasicData{
		Service: svcName,
		Jv:      string(jv),
	}
	bdJSON, err := json.Marshal(bd)
	if err != nil {
		return err
	}

	err = ts.db.Update(func(tx *buntdb.Tx) error {
		if code := info.GetCode(); code != "" {
			_, _, err := tx.Set(code, string(bdJSON), &buntdb.SetOptions{Expires: true, TTL: info.GetCodeExpiresIn()})
			return err
		}

		basicID := uuid.Must(uuid.NewRandom()).String()
		aexp := info.GetAccessExpiresIn()
		rexp := aexp
		expires := true
		if refresh := info.GetRefresh(); refresh != "" {
			rexp = info.GetRefreshCreateAt().Add(info.GetRefreshExpiresIn()).Sub(ct)
			if aexp.Seconds() > rexp.Seconds() {
				aexp = rexp
			}
			expires = info.GetRefreshExpiresIn() != 0
			_, _, err := tx.Set(refresh, basicID, &buntdb.SetOptions{Expires: expires, TTL: rexp})
			if err != nil {
				return err
			}
		}

		_, _, err = tx.Set(basicID, string(bdJSON), &buntdb.SetOptions{Expires: expires, TTL: rexp})
		if err != nil {
			return err
		}
		_, _, err = tx.Set(info.GetAccess(), basicID, &buntdb.SetOptions{Expires: expires, TTL: aexp})

		return err
	})

	return err
}

// remove key
func (ts *TokenStore) remove(key string) error {
	err := ts.db.Update(func(tx *buntdb.Tx) error {
		_, err := tx.Delete(key)

		return err
	})
	if err == buntdb.ErrNotFound {
		return nil
	}
	return err
}

// RemoveByCode use the authorization code to delete the token information
func (ts *TokenStore) RemoveByCode(ctx context.Context, code string) error {
	return ts.remove(code)
}

// TODO here it's sucks-----------------------------------
// RemoveByService removes all tokens associated with a service.
func (ts *TokenStore) RemoveByService(ctx context.Context, svcName string) error {
	var basicID string

	err := ts.db.View(func(tx *buntdb.Tx) error {
		return tx.Ascend("", func(key, val string) bool {

			var bd BasicData
			if err := json.Unmarshal([]byte(val), &bd); err != nil {
				return true // skip entries that are not BasicData
			}

			if bd.Service == svcName {
				basicID = key
				return false // found it
			}

			return true
		})
	})
	if err != nil {
		return err
	}

	if basicID == "" {
		return nil
	}

	ti, err := ts.getData(basicID)
	if err != nil {
		return err
	}
	if ti == nil {
		return nil
	}

	if err := ts.remove(ti.GetAccess()); err != nil {
		return err
	}
	if err := ts.remove(ti.GetRefresh()); err != nil {
		return err
	}
	if err := ts.remove(basicID); err != nil {
		return err
	}

	return nil
}

func (ts *TokenStore) getData(key string) (oauth2.TokenInfo, error) {
	var ti oauth2.TokenInfo
	err := ts.db.View(func(tx *buntdb.Tx) error {
		val, err := tx.Get(key)
		if err != nil {
			return err
		}

		var bd BasicData
		err = json.Unmarshal([]byte(val), &bd)
		if err != nil {
			return err
		}

		var tm models.Token
		err = json.Unmarshal([]byte(bd.Jv), &tm)
		if err != nil {
			return err
		}
		ti = &tm
		return nil
	})
	if err != nil {
		if err == buntdb.ErrNotFound {
			return nil, nil
		}
		return nil, err
	}
	return ti, nil
}

func (ts *TokenStore) getBasicID(key string) (string, error) {
	var basicID string
	err := ts.db.View(func(tx *buntdb.Tx) error {
		v, err := tx.Get(key)
		if err != nil {
			return err
		}
		basicID = v
		return nil
	})
	if err != nil {
		if err == buntdb.ErrNotFound {
			return "", nil
		}
		return "", err
	}
	return basicID, nil
}

// GetByCode use the authorization code for token information data
func (ts *TokenStore) GetByCode(ctx context.Context, code string) (oauth2.TokenInfo, error) {
	return ts.getData(code)
}
