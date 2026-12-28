package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

const TokenPrefix = "fbt_"

type Principal struct {
	ID                int64   `json:"id"`
	Issuer            string  `json:"issuer"`
	ExternalID        string  `json:"external_id"`
	IdentityType      string  `json:"identity_type"` // user | agent | system
	Role              string  `json:"role"`          // admin | member | viewer | guest | reader
	DisplayName       *string `json:"display_name"`
	OwnerID           *int64  `json:"owner_id"`
	CanCreateChannels bool    `json:"can_create_channels"`
	CredentialID      string  `json:"-"`
}

func (p Principal) IsAdmin() bool {
	return p.Role == "admin"
}

func (p Principal) IsHuman() bool {
	return p.IdentityType == "user"
}

func (p Principal) SeesEverything() bool {
	return p.Role == "admin" || p.Role == "reader"
}

func (p Principal) MayPost() bool {
	return p.Role != "viewer" && p.Role != "reader"
}

func (p Principal) MayCreateChannels() bool {
	if p.Role == "admin" {
		return true
	}
	if p.IsHuman() {
		return p.Role == "member"
	}
	return p.Role == "member" && p.CanCreateChannels
}

func (p Principal) MayInviteAgents() bool {
	if p.Role == "admin" {
		return true
	}
	return p.IsHuman() && (p.Role == "member" || p.Role == "guest")
}

func OwnerRolesFor(agentRole string) []string {
	switch agentRole {
	case "admin", "reader":
		return []string{"admin"}
	case "guest":
		return []string{"admin", "member", "guest"}
	default:
		return []string{"admin", "member"}
	}
}

func ValidHumanRole(r string) bool {
	switch r {
	case "admin", "member", "viewer", "guest":
		return true
	default:
		return false
	}
}

func ValidAgentRole(r string) bool {
	switch r {
	case "admin", "reader", "member", "guest":
		return true
	default:
		return false
	}
}

func ValidIdentityType(t string) bool {
	return t == "user" || t == "agent" || t == "system"
}

// NewToken generates (credentialID, fullToken, sha256OfSecret).
// Format matches msgboard: fbt_<16 hex id>.<32 random bytes base64url unpadded>.
func NewToken() (credID string, fullToken string, secretHash []byte, err error) {
	idBytes := make([]byte, 8)
	if _, err = rand.Read(idBytes); err != nil {
		return "", "", nil, err
	}
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		return "", "", nil, err
	}
	credID = hex.EncodeToString(idBytes)
	secretText := base64.RawURLEncoding.EncodeToString(secret)
	sum := sha256.Sum256(secret)
	return credID, TokenPrefix + credID + "." + secretText, sum[:], nil
}

// ParseToken splits a bearer token into (credID, secretBytes).
func ParseToken(token string) (string, []byte, bool) {
	if !strings.HasPrefix(token, TokenPrefix) {
		return "", nil, false
	}
	rest := token[len(TokenPrefix):]
	credID, secretText, ok := strings.Cut(rest, ".")
	if !ok || len(credID) != 16 {
		return "", nil, false
	}
	if _, err := hex.DecodeString(credID); err != nil {
		return "", nil, false
	}
	secret, err := base64.RawURLEncoding.DecodeString(secretText)
	if err != nil || len(secret) != 32 {
		return "", nil, false
	}
	return credID, secret, true
}

// SecretMatches checks sha256(secret) == storedHash in constant time.
func SecretMatches(secret []byte, storedHash []byte) bool {
	sum := sha256.Sum256(secret)
	return subtle.ConstantTimeCompare(sum[:], storedHash) == 1
}

// NewInviteCode generates (plainCode, sha256Hash).
func NewInviteCode() (string, []byte, error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(code))
	return code, sum[:], nil
}

func HashInviteCode(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}
