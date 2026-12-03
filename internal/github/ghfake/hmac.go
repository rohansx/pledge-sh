package ghfake

import (
	"crypto/hmac"
	"crypto/sha256"
)

func hmacSHA256(secret, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return m.Sum(nil)
}
