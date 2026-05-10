package webauthn

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

const (
	envelopeAuthenticatorDataKey uint64 = 1
	envelopeClientDataJSONKey    uint64 = 2
	envelopeSignatureKey         uint64 = 3
)

var cborEncMode = mustCBORCanonicalEncMode()

// SignatureEnvelope carries the WebAuthn assertion pieces in MPCium's existing
// signature field.
type SignatureEnvelope struct {
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
}

// EncodeEnvelope CBOR-encodes the WebAuthn assertion envelope as
// {1: authenticatorData, 2: clientDataJSON, 3: signature}.
func EncodeEnvelope(envelope SignatureEnvelope) ([]byte, error) {
	payload := map[uint64][]byte{
		envelopeAuthenticatorDataKey: envelope.AuthenticatorData,
		envelopeClientDataJSONKey:    envelope.ClientDataJSON,
		envelopeSignatureKey:         envelope.Signature,
	}

	encoded, err := cborEncMode.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to encode WebAuthn signature envelope: %w", err)
	}
	return encoded, nil
}

// DecodeEnvelope decodes the CBOR WebAuthn assertion envelope carried in an
// MPCium signature field.
func DecodeEnvelope(data []byte) (SignatureEnvelope, error) {
	if len(data) == 0 {
		return SignatureEnvelope{}, fmt.Errorf("WebAuthn signature envelope is empty")
	}

	var payload map[uint64][]byte
	if err := cbor.Unmarshal(data, &payload); err != nil {
		return SignatureEnvelope{}, fmt.Errorf("failed to decode WebAuthn signature envelope: %w", err)
	}
	if len(payload) != 3 {
		return SignatureEnvelope{}, fmt.Errorf("WebAuthn signature envelope must contain exactly keys 1, 2, and 3")
	}

	authenticatorData, ok := payload[envelopeAuthenticatorDataKey]
	if !ok {
		return SignatureEnvelope{}, fmt.Errorf("WebAuthn signature envelope missing authenticator data key 1")
	}
	clientDataJSON, ok := payload[envelopeClientDataJSONKey]
	if !ok {
		return SignatureEnvelope{}, fmt.Errorf("WebAuthn signature envelope missing client data JSON key 2")
	}
	signature, ok := payload[envelopeSignatureKey]
	if !ok {
		return SignatureEnvelope{}, fmt.Errorf("WebAuthn signature envelope missing signature key 3")
	}
	if len(authenticatorData) == 0 {
		return SignatureEnvelope{}, fmt.Errorf("WebAuthn signature envelope authenticator data is empty")
	}
	if len(clientDataJSON) == 0 {
		return SignatureEnvelope{}, fmt.Errorf("WebAuthn signature envelope client data JSON is empty")
	}
	if len(signature) == 0 {
		return SignatureEnvelope{}, fmt.Errorf("WebAuthn signature envelope signature is empty")
	}

	return SignatureEnvelope{
		AuthenticatorData: authenticatorData,
		ClientDataJSON:    clientDataJSON,
		Signature:         signature,
	}, nil
}

func mustCBORCanonicalEncMode() cbor.EncMode {
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		panic(fmt.Sprintf("failed to create canonical CBOR encoder: %v", err))
	}
	return mode
}
