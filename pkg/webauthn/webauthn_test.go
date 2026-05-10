package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

const (
	testRPID   = "auth.example.com"
	testOrigin = "https://auth.example.com"
)

type ecdsaSignature struct {
	R, S *big.Int
}

type assertionFixture struct {
	key               *ecdsa.PrivateKey
	challenge         []byte
	authenticatorData []byte
	clientDataJSON    []byte
	signature         []byte
}

func TestVerify(t *testing.T) {
	fixture := newAssertionFixture(t, true)

	tests := []struct {
		name              string
		pub               *ecdsa.PublicKey
		rpID              string
		origin            string
		challenge         []byte
		authenticatorData []byte
		clientDataJSON    []byte
		signature         []byte
		requireUV         bool
		wantErr           string
	}{
		{
			name:              "valid assertion",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: fixture.authenticatorData,
			clientDataJSON:    fixture.clientDataJSON,
			signature:         fixture.signature,
			requireUV:         true,
		},
		{
			name:              "wrong RP ID",
			pub:               &fixture.key.PublicKey,
			rpID:              "wallet.example.com",
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: fixture.authenticatorData,
			clientDataJSON:    fixture.clientDataJSON,
			signature:         fixture.signature,
			requireUV:         true,
			wantErr:           "RP ID hash",
		},
		{
			name:              "wrong origin",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            "https://auth.example.com/",
			challenge:         fixture.challenge,
			authenticatorData: fixture.authenticatorData,
			clientDataJSON:    fixture.clientDataJSON,
			signature:         fixture.signature,
			requireUV:         true,
			wantErr:           "origin",
		},
		{
			name:              "wrong challenge",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         []byte("different challenge"),
			authenticatorData: fixture.authenticatorData,
			clientDataJSON:    fixture.clientDataJSON,
			signature:         fixture.signature,
			requireUV:         true,
			wantErr:           "challenge",
		},
		{
			name:              "missing UP flag",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: withFlags(fixture.authenticatorData, authenticatorFlagUV),
			clientDataJSON:    fixture.clientDataJSON,
			signature:         resignAssertion(t, fixture.key, withFlags(fixture.authenticatorData, authenticatorFlagUV), fixture.clientDataJSON),
			requireUV:         true,
			wantErr:           "user-presence",
		},
		{
			name:              "missing UV flag when required",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: withFlags(fixture.authenticatorData, authenticatorFlagUP),
			clientDataJSON:    fixture.clientDataJSON,
			signature:         resignAssertion(t, fixture.key, withFlags(fixture.authenticatorData, authenticatorFlagUP), fixture.clientDataJSON),
			requireUV:         true,
			wantErr:           "user-verification",
		},
		{
			name:              "UV flag optional",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: withFlags(fixture.authenticatorData, authenticatorFlagUP),
			clientDataJSON:    fixture.clientDataJSON,
			signature:         resignAssertion(t, fixture.key, withFlags(fixture.authenticatorData, authenticatorFlagUP), fixture.clientDataJSON),
			requireUV:         false,
		},
		{
			name:              "signature with trailing bytes",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: fixture.authenticatorData,
			clientDataJSON:    fixture.clientDataJSON,
			signature:         append(append([]byte{}, fixture.signature...), 0),
			requireUV:         true,
			wantErr:           "length",
		},
		{
			name:              "signature with high-S",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: fixture.authenticatorData,
			clientDataJSON:    fixture.clientDataJSON,
			signature:         highSSignature(t, fixture.signature, fixture.key.Curve.Params().N),
			requireUV:         true,
			wantErr:           "low-S",
		},
		{
			name:              "malformed DER",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: fixture.authenticatorData,
			clientDataJSON:    fixture.clientDataJSON,
			signature:         []byte{0x30, 0x03, 0x02, 0x01},
			requireUV:         true,
			wantErr:           "DER",
		},
		{
			name:              "malformed clientDataJSON",
			pub:               &fixture.key.PublicKey,
			rpID:              testRPID,
			origin:            testOrigin,
			challenge:         fixture.challenge,
			authenticatorData: fixture.authenticatorData,
			clientDataJSON:    []byte(`{"type":`),
			signature:         fixture.signature,
			requireUV:         true,
			wantErr:           "clientDataJSON",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Verify(tt.pub, tt.rpID, tt.origin, tt.challenge, tt.authenticatorData, tt.clientDataJSON, tt.signature, tt.requireUV)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Verify() unexpected error = %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Verify() expected error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Verify() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	fixture := newAssertionFixture(t, true)
	envelope := SignatureEnvelope{
		AuthenticatorData: fixture.authenticatorData,
		ClientDataJSON:    fixture.clientDataJSON,
		Signature:         fixture.signature,
	}

	encoded, err := EncodeEnvelope(envelope)
	if err != nil {
		t.Fatalf("EncodeEnvelope() error = %v", err)
	}
	decoded, err := DecodeEnvelope(encoded)
	if err != nil {
		t.Fatalf("DecodeEnvelope() error = %v", err)
	}

	if !bytes.Equal(decoded.AuthenticatorData, envelope.AuthenticatorData) {
		t.Fatal("decoded authenticator data does not match")
	}
	if !bytes.Equal(decoded.ClientDataJSON, envelope.ClientDataJSON) {
		t.Fatal("decoded client data JSON does not match")
	}
	if !bytes.Equal(decoded.Signature, envelope.Signature) {
		t.Fatal("decoded signature does not match")
	}
}

func newAssertionFixture(t *testing.T, requireUV bool) assertionFixture {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	challenge := []byte("mpcium canonical message bytes")
	flags := byte(authenticatorFlagUP)
	if requireUV {
		flags |= authenticatorFlagUV
	}
	authenticatorData := authenticatorDataFor(testRPID, flags)
	clientDataJSON := []byte(fmt.Sprintf(
		`{"type":"webauthn.get","challenge":"%s","origin":"%s","crossOrigin":false}`,
		base64.RawURLEncoding.EncodeToString(challenge),
		testOrigin,
	))
	signature := resignAssertion(t, key, authenticatorData, clientDataJSON)

	return assertionFixture{
		key:               key,
		challenge:         challenge,
		authenticatorData: authenticatorData,
		clientDataJSON:    clientDataJSON,
		signature:         signature,
	}
}

func authenticatorDataFor(rpID string, flags byte) []byte {
	rpIDHash := sha256.Sum256([]byte(rpID))
	authenticatorData := make([]byte, 37)
	copy(authenticatorData[:32], rpIDHash[:])
	authenticatorData[32] = flags
	return authenticatorData
}

func withFlags(authenticatorData []byte, flags byte) []byte {
	copyData := append([]byte{}, authenticatorData...)
	copyData[32] = flags
	return copyData
}

func resignAssertion(t *testing.T, key *ecdsa.PrivateKey, authenticatorData, clientDataJSON []byte) []byte {
	t.Helper()

	clientDataHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte{}, authenticatorData...), clientDataHash[:]...)
	digest := sha256.Sum256(signed)

	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	halfN := new(big.Int).Rsh(new(big.Int).Set(key.Curve.Params().N), 1)
	if s.Cmp(halfN) > 0 {
		s.Sub(key.Curve.Params().N, s)
	}

	encoded, err := asn1.Marshal(ecdsaSignature{R: r, S: s})
	if err != nil {
		t.Fatalf("asn1.Marshal() error = %v", err)
	}
	return encoded
}

func highSSignature(t *testing.T, lowSSignature []byte, order *big.Int) []byte {
	t.Helper()

	var parsed ecdsaSignature
	if _, err := asn1.Unmarshal(lowSSignature, &parsed); err != nil {
		t.Fatalf("asn1.Unmarshal() error = %v", err)
	}
	parsed.S.Sub(order, parsed.S)
	encoded, err := asn1.Marshal(parsed)
	if err != nil {
		t.Fatalf("asn1.Marshal() error = %v", err)
	}
	return encoded
}
