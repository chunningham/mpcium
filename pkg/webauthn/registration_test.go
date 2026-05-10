package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseRegistrationJSON(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	regJSON, credentialID, publicKeyHex := registrationFixture(t, key, "auth.example.com", "https://auth.example.com")

	credential, err := ParseRegistrationJSON(regJSON, RegistrationOptions{
		ExpectedRPID:   "auth.example.com",
		ExpectedOrigin: "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("ParseRegistrationJSON() error = %v", err)
	}
	if credential.CredentialID != credentialID {
		t.Fatalf("CredentialID = %q, want %q", credential.CredentialID, credentialID)
	}
	if credential.PublicKeyHex != publicKeyHex {
		t.Fatalf("PublicKeyHex = %q, want %q", credential.PublicKeyHex, publicKeyHex)
	}
	if credential.RPID != "auth.example.com" {
		t.Fatalf("RPID = %q", credential.RPID)
	}
	if credential.Origin != "https://auth.example.com" {
		t.Fatalf("Origin = %q", credential.Origin)
	}
	if !credential.UserPresent || !credential.UserVerified {
		t.Fatal("expected UP and UV flags")
	}
}

func TestParseRegistrationJSONErrors(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	regJSON, _, _ := registrationFixture(t, key, "auth.example.com", "https://auth.example.com")

	tests := []struct {
		name    string
		mutate  func(map[string]any)
		opts    RegistrationOptions
		wantErr string
	}{
		{
			name:    "wrong rp id",
			opts:    RegistrationOptions{ExpectedRPID: "wallet.example.com", ExpectedOrigin: "https://auth.example.com"},
			wantErr: "RP ID hash",
		},
		{
			name:    "wrong origin",
			opts:    RegistrationOptions{ExpectedRPID: "auth.example.com", ExpectedOrigin: "https://wallet.example.com"},
			wantErr: "origin",
		},
		{
			name: "public key mismatch",
			mutate: func(payload map[string]any) {
				payload["public_key"] = "04" + strings.Repeat("00", 64)
			},
			opts:    RegistrationOptions{ExpectedRPID: "auth.example.com", ExpectedOrigin: "https://auth.example.com"},
			wantErr: "public_key",
		},
		{
			name: "attestation required rejects none",
			opts: RegistrationOptions{
				ExpectedRPID:       "auth.example.com",
				ExpectedOrigin:     "https://auth.example.com",
				RequireAttestation: true,
				TrustAnchorFile:    "roots.pem",
			},
			wantErr: "attestation format",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var payload map[string]any
			if err := json.Unmarshal(regJSON, &payload); err != nil {
				t.Fatalf("json.Unmarshal() error = %v", err)
			}
			if tt.mutate != nil {
				tt.mutate(payload)
			}
			input, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("json.Marshal() error = %v", err)
			}
			_, err = ParseRegistrationJSON(input, tt.opts)
			if err == nil {
				t.Fatalf("ParseRegistrationJSON() expected error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseRegistrationJSON() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func registrationFixture(t *testing.T, key *ecdsa.PrivateKey, rpID, origin string) ([]byte, string, string) {
	t.Helper()

	credentialID := []byte("credential-id")
	coseKey, err := cborEncMode.Marshal(map[int64]any{
		1:  coseKtyEC2,
		3:  coseAlgES256,
		-1: coseCurveP256,
		-2: key.X.FillBytes(make([]byte, 32)),
		-3: key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatalf("failed to encode COSE key: %v", err)
	}

	rpIDHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 0, 55+len(credentialID)+len(coseKey))
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, authenticatorFlagUP|authenticatorFlagUV|authenticatorFlagAT)
	authData = append(authData, 0, 0, 0, 0)
	authData = append(authData, make([]byte, 16)...)
	authData = append(authData, byte(len(credentialID)>>8), byte(len(credentialID)))
	authData = append(authData, credentialID...)
	authData = append(authData, coseKey...)

	attestationObject, err := cborEncMode.Marshal(map[string]any{
		"fmt":      "none",
		"authData": authData,
		"attStmt":  map[string]any{},
	})
	if err != nil {
		t.Fatalf("failed to encode attestation object: %v", err)
	}

	clientDataJSON := []byte(`{"type":"webauthn.create","challenge":"` +
		base64.RawURLEncoding.EncodeToString([]byte("registration challenge")) +
		`","origin":"` + origin + `"}`)
	publicKey := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	payload := map[string]any{
		"credential_id":      base64.RawURLEncoding.EncodeToString(credentialID),
		"public_key":         hex.EncodeToString(publicKey),
		"rp_id":              rpID,
		"origin":             origin,
		"attestation_object": base64.RawURLEncoding.EncodeToString(attestationObject),
		"client_data_json":   base64.RawURLEncoding.EncodeToString(clientDataJSON),
	}
	regJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("failed to marshal registration fixture: %v", err)
	}
	return regJSON, base64.RawURLEncoding.EncodeToString(credentialID), hex.EncodeToString(publicKey)
}
