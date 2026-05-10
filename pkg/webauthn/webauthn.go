package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
)

const (
	clientDataTypeGet   = "webauthn.get"
	authenticatorFlagUP = 0x01
	authenticatorFlagUV = 0x04
)

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// Verify verifies a WebAuthn P-256 assertion signature over challenge.
func Verify(pub *ecdsa.PublicKey, expectedRPID, expectedOrigin string,
	challenge, authenticatorData, clientDataJSON, signature []byte,
	requireUV bool,
) error {
	if pub == nil {
		return fmt.Errorf("public key is nil")
	}
	if pub.Curve != elliptic.P256() {
		return fmt.Errorf("public key is not on P-256 curve")
	}
	if expectedRPID == "" {
		return fmt.Errorf("expected RP ID is empty")
	}
	if expectedOrigin == "" {
		return fmt.Errorf("expected origin is empty")
	}
	if len(challenge) == 0 {
		return fmt.Errorf("challenge is empty")
	}

	// WebAuthn Level 2 section 7.2 steps 11-12: parse CollectedClientData
	// while preserving the exact clientDataJSON bytes for the signature hash,
	// then require type "webauthn.get", exact origin, and matching challenge.
	var parsed clientData
	if err := json.Unmarshal(clientDataJSON, &parsed); err != nil {
		return fmt.Errorf("failed to parse clientDataJSON: %w", err)
	}
	if parsed.Type != clientDataTypeGet {
		return fmt.Errorf("unexpected clientDataJSON type %q", parsed.Type)
	}
	if parsed.Origin != expectedOrigin {
		return fmt.Errorf("unexpected clientDataJSON origin %q", parsed.Origin)
	}
	decodedChallenge, err := base64.RawURLEncoding.DecodeString(parsed.Challenge)
	if err != nil {
		return fmt.Errorf("failed to base64url decode clientDataJSON challenge: %w", err)
	}
	if !bytes.Equal(decodedChallenge, challenge) {
		return fmt.Errorf("clientDataJSON challenge does not match expected challenge")
	}

	// WebAuthn Level 2 section 7.2 step 15: verify rpIdHash is the SHA-256
	// digest of the configured RP ID.
	if len(authenticatorData) < 37 {
		return fmt.Errorf("authenticator data must be at least 37 bytes")
	}
	rpIDHash := sha256.Sum256([]byte(expectedRPID))
	if !bytes.Equal(authenticatorData[:32], rpIDHash[:]) {
		return fmt.Errorf("authenticator data RP ID hash does not match expected RP ID")
	}

	// WebAuthn Level 2 section 7.2 steps 16-17: require user presence and,
	// when configured, user verification.
	flags := authenticatorData[32]
	if flags&authenticatorFlagUP == 0 {
		return fmt.Errorf("authenticator data is missing user-presence flag")
	}
	if requireUV && flags&authenticatorFlagUV == 0 {
		return fmt.Errorf("authenticator data is missing user-verification flag")
	}

	// WebAuthn Level 2 section 7.2 step 19: verify the signature over
	// authenticatorData || SHA-256(clientDataJSON). The ECDSA signature is DER
	// decoded locally to reject trailing bytes, non-canonical integers, and
	// high-S malleable signatures before ecdsa.Verify.
	clientDataHash := sha256.Sum256(clientDataJSON)
	signed := make([]byte, 0, len(authenticatorData)+len(clientDataHash))
	signed = append(signed, authenticatorData...)
	signed = append(signed, clientDataHash[:]...)
	digest := sha256.Sum256(signed)

	r, s, err := parseECDSADER(signature, pub.Params().N)
	if err != nil {
		return fmt.Errorf("invalid ECDSA signature encoding: %w", err)
	}
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return fmt.Errorf("invalid WebAuthn signature")
	}

	return nil
}

func parseECDSADER(signature []byte, order *big.Int) (*big.Int, *big.Int, error) {
	if len(signature) == 0 {
		return nil, nil, fmt.Errorf("signature is empty")
	}
	if order == nil || order.Sign() <= 0 {
		return nil, nil, fmt.Errorf("curve order is invalid")
	}
	if signature[0] != 0x30 {
		return nil, nil, fmt.Errorf("signature must start with DER SEQUENCE")
	}

	offset := 1
	seqLen, err := readDERLength(signature, &offset)
	if err != nil {
		return nil, nil, err
	}
	if seqLen != len(signature)-offset {
		return nil, nil, fmt.Errorf("DER SEQUENCE length does not match signature length")
	}

	r, err := readDERInteger(signature, &offset, order)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid r: %w", err)
	}
	s, err := readDERInteger(signature, &offset, order)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid s: %w", err)
	}
	if offset != len(signature) {
		return nil, nil, fmt.Errorf("DER signature has trailing bytes")
	}

	halfOrder := new(big.Int).Rsh(new(big.Int).Set(order), 1)
	if s.Cmp(halfOrder) > 0 {
		return nil, nil, fmt.Errorf("signature S value is not low-S")
	}

	return r, s, nil
}

func readDERLength(data []byte, offset *int) (int, error) {
	if *offset >= len(data) {
		return 0, fmt.Errorf("missing DER length")
	}

	first := data[*offset]
	*offset++
	if first&0x80 == 0 {
		return int(first), nil
	}

	lengthBytes := int(first & 0x7f)
	if lengthBytes == 0 {
		return 0, fmt.Errorf("indefinite DER length is not allowed")
	}
	if lengthBytes > 4 {
		return 0, fmt.Errorf("DER length uses too many bytes")
	}
	if *offset+lengthBytes > len(data) {
		return 0, fmt.Errorf("DER length exceeds input")
	}
	if data[*offset] == 0 {
		return 0, fmt.Errorf("DER length is not minimally encoded")
	}

	length := 0
	for range lengthBytes {
		length = (length << 8) | int(data[*offset])
		*offset++
	}
	if length < 128 {
		return 0, fmt.Errorf("DER long-form length used for short length")
	}
	if length > len(data)-*offset {
		return 0, fmt.Errorf("DER length exceeds remaining input")
	}

	return length, nil
}

func readDERInteger(data []byte, offset *int, order *big.Int) (*big.Int, error) {
	if *offset >= len(data) || data[*offset] != 0x02 {
		return nil, fmt.Errorf("missing DER INTEGER")
	}
	*offset++

	length, err := readDERLength(data, offset)
	if err != nil {
		return nil, err
	}
	if length == 0 {
		return nil, fmt.Errorf("DER INTEGER is empty")
	}
	if *offset+length > len(data) {
		return nil, fmt.Errorf("DER INTEGER length exceeds input")
	}

	integerBytes := data[*offset : *offset+length]
	*offset += length

	if integerBytes[0]&0x80 != 0 {
		return nil, fmt.Errorf("DER INTEGER is negative")
	}
	if length > 1 && integerBytes[0] == 0x00 && integerBytes[1]&0x80 == 0 {
		return nil, fmt.Errorf("DER INTEGER has unnecessary leading zero")
	}

	value := new(big.Int).SetBytes(integerBytes)
	if value.Sign() <= 0 {
		return nil, fmt.Errorf("DER INTEGER must be positive")
	}
	if value.Cmp(order) >= 0 {
		return nil, fmt.Errorf("DER INTEGER must be less than curve order")
	}

	return value, nil
}
