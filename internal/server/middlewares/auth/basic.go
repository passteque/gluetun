package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
)

type basicAuthMethod struct {
	usernameDigest [sha256.Size]byte
	passwordDigest [sha256.Size]byte
}

func newBasicAuthMethod(username, password string) *basicAuthMethod {
	return &basicAuthMethod{
		usernameDigest: sha256.Sum256([]byte(username)),
		passwordDigest: sha256.Sum256([]byte(password)),
	}
}

// equal returns true if another auth checker is equal.
// This is used to deduplicate checkers for a particular route.
func (a *basicAuthMethod) equal(other authorizationChecker) bool {
	otherBasicMethod, ok := other.(*basicAuthMethod)
	if !ok {
		return false
	}
	return a.usernameDigest == otherBasicMethod.usernameDigest &&
		a.passwordDigest == otherBasicMethod.passwordDigest
}

func (a *basicAuthMethod) isAuthorized(headers http.Header, request *http.Request) bool {
	username, password, ok := request.BasicAuth()
	if !ok {
		headers.Set("WWW-Authenticate", `Basic realm="restricted", charset="UTF-8"`)
		return false
	}
	requestUsernameDigest := sha256.Sum256([]byte(username))
	requestPasswordDigest := sha256.Sum256([]byte(password))
	usernameEqual := subtle.ConstantTimeCompare(a.usernameDigest[:], requestUsernameDigest[:]) == 1
	passwordEqual := subtle.ConstantTimeCompare(a.passwordDigest[:], requestPasswordDigest[:]) == 1
	return usernameEqual && passwordEqual
}
