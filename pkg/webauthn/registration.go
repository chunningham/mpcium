package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/fxamacker/cbor/v2"
)

const (
	coseKtyEC2    int64 = 2
	coseAlgES256  int64 = -7
	coseAlgRS256  int64 = -257
	coseCurveP256 int64 = 1

	authenticatorFlagAT = 0x40
)

type registrationJSON struct {
	CredentialID      string                    `json:"credential_id"`
	PublicKey         string                    `json:"public_key"`
	RPID              string                    `json:"rp_id"`
	Origin            string                    `json:"origin"`
	AttestationObject string                    `json:"attestation_object"`
	ClientDataJSON    string                    `json:"client_data_json"`
	RawID             string                    `json:"rawId"`
	ID                string                    `json:"id"`
	Response          *registrationJSONResponse `json:"response"`
}

type registrationJSONResponse struct {
	AttestationObject string `json:"attestationObject"`
	ClientDataJSON    string `json:"clientDataJSON"`
}

type attestationObject struct {
	Fmt      string         `cbor:"fmt"`
	AuthData []byte         `cbor:"authData"`
	AttStmt  map[string]any `cbor:"attStmt"`
}

type coseEC2Key struct {
	Algorithm int64
	X         []byte
	Y         []byte
}

// RegistrationOptions controls validation of browser registration JSON.
type RegistrationOptions struct {
	ExpectedRPID       string
	ExpectedOrigin     string
	RequireAttestation bool
	TrustAnchorFile    string
}

// RegistrationCredential is the WebAuthn credential material needed in MPCium
// configuration.
type RegistrationCredential struct {
	CredentialID       string
	PublicKeyHex       string
	RPID               string
	Origin             string
	AttestationFormat  string
	UserVerified       bool
	UserPresent        bool
	AttestationTrusted bool
}

// ParseRegistrationJSON parses and validates JSON produced by the static
// WebAuthn registration page.
func ParseRegistrationJSON(input []byte, opts RegistrationOptions) (RegistrationCredential, error) {
	var reg registrationJSON
	if err := json.Unmarshal(input, &reg); err != nil {
		return RegistrationCredential{}, fmt.Errorf("failed to parse registration JSON: %w", err)
	}
	normalizeRegistrationJSON(&reg)

	if reg.AttestationObject == "" {
		return RegistrationCredential{}, fmt.Errorf("attestation_object is required")
	}
	attestationObjectBytes, err := decodeBase64URL(reg.AttestationObject)
	if err != nil {
		return RegistrationCredential{}, fmt.Errorf("attestation_object must be base64url: %w", err)
	}

	var attObj attestationObject
	if err := cbor.Unmarshal(attestationObjectBytes, &attObj); err != nil {
		return RegistrationCredential{}, fmt.Errorf("failed to decode attestation_object CBOR: %w", err)
	}

	authData, err := parseAttestedCredentialData(attObj.AuthData)
	if err != nil {
		return RegistrationCredential{}, err
	}

	credentialID := base64.RawURLEncoding.EncodeToString(authData.CredentialID)
	if reg.CredentialID != "" && reg.CredentialID != credentialID {
		return RegistrationCredential{}, fmt.Errorf("credential_id does not match attestation object credential ID")
	}

	publicKeyHex := hex.EncodeToString(authData.PublicKey)
	if reg.PublicKey != "" && reg.PublicKey != publicKeyHex {
		return RegistrationCredential{}, fmt.Errorf("public_key does not match attestation object COSE public key")
	}

	rpID := firstNonEmpty(opts.ExpectedRPID, reg.RPID)
	if rpID == "" {
		return RegistrationCredential{}, fmt.Errorf("rp_id is required")
	}
	rpIDHash := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(attObj.AuthData[:32], rpIDHash[:]) {
		return RegistrationCredential{}, fmt.Errorf("attestation object RP ID hash does not match rp_id")
	}

	origin := firstNonEmpty(opts.ExpectedOrigin, reg.Origin)
	if origin == "" {
		originFromClientData, err := originFromClientDataJSON(reg.ClientDataJSON)
		if err != nil {
			return RegistrationCredential{}, err
		}
		origin = originFromClientData
	}
	if reg.ClientDataJSON != "" {
		originFromClientData, err := originFromClientDataJSON(reg.ClientDataJSON)
		if err != nil {
			return RegistrationCredential{}, err
		}
		if originFromClientData != origin {
			return RegistrationCredential{}, fmt.Errorf("clientDataJSON origin does not match expected origin")
		}
	}

	trusted := false
	if opts.RequireAttestation {
		if opts.TrustAnchorFile == "" {
			return RegistrationCredential{}, fmt.Errorf("trust anchor file is required when attestation is required")
		}
		clientDataJSONBytes, err := decodeBase64URL(reg.ClientDataJSON)
		if err != nil {
			return RegistrationCredential{}, fmt.Errorf("client_data_json is required and must be base64url when attestation is required: %w", err)
		}
		if err := verifyAttestation(attObj, clientDataJSONBytes, opts.TrustAnchorFile); err != nil {
			return RegistrationCredential{}, err
		}
		trusted = true
	}

	return RegistrationCredential{
		CredentialID:       credentialID,
		PublicKeyHex:       publicKeyHex,
		RPID:               rpID,
		Origin:             origin,
		AttestationFormat:  attObj.Fmt,
		UserVerified:       authData.UserVerified,
		UserPresent:        authData.UserPresent,
		AttestationTrusted: trusted,
	}, nil
}

type attestedCredentialData struct {
	CredentialID []byte
	PublicKey    []byte
	UserPresent  bool
	UserVerified bool
}

func parseAttestedCredentialData(authData []byte) (attestedCredentialData, error) {
	if len(authData) < 55 {
		return attestedCredentialData{}, fmt.Errorf("authenticator data is too short for attested credential data")
	}
	flags := authData[32]
	if flags&authenticatorFlagAT == 0 {
		return attestedCredentialData{}, fmt.Errorf("authenticator data missing attested credential data flag")
	}
	credentialIDLength := int(binary.BigEndian.Uint16(authData[53:55]))
	credentialIDEnd := 55 + credentialIDLength
	if credentialIDLength == 0 || credentialIDEnd > len(authData) {
		return attestedCredentialData{}, fmt.Errorf("authenticator data has invalid credential ID length")
	}

	coseKeyBytes := authData[credentialIDEnd:]
	publicKey, err := parseCOSEP256PublicKey(coseKeyBytes)
	if err != nil {
		return attestedCredentialData{}, err
	}

	return attestedCredentialData{
		CredentialID: append([]byte{}, authData[55:credentialIDEnd]...),
		PublicKey:    publicKey,
		UserPresent:  flags&authenticatorFlagUP != 0,
		UserVerified: flags&authenticatorFlagUV != 0,
	}, nil
}

func parseCOSEP256PublicKey(coseKeyBytes []byte) ([]byte, error) {
	var coseKey map[int64]any
	if err := cbor.Unmarshal(coseKeyBytes, &coseKey); err != nil {
		return nil, fmt.Errorf("failed to decode COSE public key: %w", err)
	}

	key, err := parseCOSEEC2Key(coseKey)
	if err != nil {
		return nil, err
	}
	if key.Algorithm != coseAlgES256 {
		return nil, fmt.Errorf("COSE public key algorithm must be ES256 (-7)")
	}
	if len(key.X) != 32 || len(key.Y) != 32 {
		return nil, fmt.Errorf("COSE public key coordinates must be 32 bytes")
	}

	publicKey := make([]byte, 65)
	publicKey[0] = 0x04
	copy(publicKey[1:33], key.X)
	copy(publicKey[33:], key.Y)
	x, y := elliptic.Unmarshal(elliptic.P256(), publicKey)
	if x == nil || y == nil {
		return nil, fmt.Errorf("COSE public key point is not on P-256")
	}
	return publicKey, nil
}

func parseCOSEEC2Key(coseKey map[int64]any) (coseEC2Key, error) {
	kty, err := coseInt(coseKey[1])
	if err != nil {
		return coseEC2Key{}, fmt.Errorf("COSE public key missing kty: %w", err)
	}
	if kty != coseKtyEC2 {
		return coseEC2Key{}, fmt.Errorf("COSE public key kty must be EC2 (2)")
	}
	alg, err := coseInt(coseKey[3])
	if err != nil {
		return coseEC2Key{}, fmt.Errorf("COSE public key missing alg: %w", err)
	}
	crv, err := coseInt(coseKey[-1])
	if err != nil {
		return coseEC2Key{}, fmt.Errorf("COSE public key missing crv: %w", err)
	}
	if crv != coseCurveP256 {
		return coseEC2Key{}, fmt.Errorf("COSE public key crv must be P-256 (1)")
	}
	x, ok := coseKey[-2].([]byte)
	if !ok || len(x) == 0 {
		return coseEC2Key{}, fmt.Errorf("COSE public key missing x coordinate")
	}
	y, ok := coseKey[-3].([]byte)
	if !ok || len(y) == 0 {
		return coseEC2Key{}, fmt.Errorf("COSE public key missing y coordinate")
	}
	return coseEC2Key{Algorithm: alg, X: x, Y: y}, nil
}

func verifyAttestation(attObj attestationObject, clientDataJSON []byte, trustAnchorFile string) error {
	switch attObj.Fmt {
	case "packed":
		return verifyPackedAttestation(attObj, clientDataJSON, trustAnchorFile)
	case "none", "":
		return fmt.Errorf("attestation format %q is not acceptable when attestation is required", attObj.Fmt)
	default:
		return fmt.Errorf("unsupported attestation format %q", attObj.Fmt)
	}
}

func verifyPackedAttestation(attObj attestationObject, clientDataJSON []byte, trustAnchorFile string) error {
	alg, err := coseInt(attObj.AttStmt["alg"])
	if err != nil {
		return fmt.Errorf("packed attestation missing alg: %w", err)
	}
	sig, ok := attObj.AttStmt["sig"].([]byte)
	if !ok || len(sig) == 0 {
		return fmt.Errorf("packed attestation missing sig")
	}
	certs, err := attestationCertificates(attObj.AttStmt["x5c"])
	if err != nil {
		return err
	}
	if len(certs) == 0 {
		return fmt.Errorf("packed attestation requires x5c certificate chain")
	}
	if err := verifyCertificateChain(certs, trustAnchorFile); err != nil {
		return err
	}

	clientDataHash := sha256.Sum256(clientDataJSON)
	signedData := append(append([]byte{}, attObj.AuthData...), clientDataHash[:]...)
	return verifyAttestationSignature(certs[0], alg, signedData, sig)
}

func attestationCertificates(value any) ([]*x509.Certificate, error) {
	rawCerts, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("packed attestation missing x5c certificate chain")
	}

	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		certBytes, ok := raw.([]byte)
		if !ok {
			return nil, fmt.Errorf("packed attestation x5c contains non-certificate value")
		}
		cert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse attestation certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func verifyCertificateChain(certs []*x509.Certificate, trustAnchorFile string) error {
	roots, err := loadTrustAnchors(trustAnchorFile)
	if err != nil {
		return err
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err = certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return fmt.Errorf("attestation certificate chain verification failed: %w", err)
	}
	return nil
}

func verifyAttestationSignature(cert *x509.Certificate, alg int64, signedData, sig []byte) error {
	digest := sha256.Sum256(signedData)

	switch alg {
	case coseAlgES256:
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("packed attestation certificate public key is not ECDSA")
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return fmt.Errorf("packed attestation signature verification failed")
		}
	case coseAlgRS256:
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("packed attestation certificate public key is not RSA")
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return fmt.Errorf("packed attestation signature verification failed: %w", err)
		}
	default:
		return fmt.Errorf("unsupported packed attestation COSE alg %d", alg)
	}
	return nil
}

func loadTrustAnchors(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read trust anchor file: %w", err)
	}
	roots := x509.NewCertPool()
	for {
		block, rest := pem.Decode(pemBytes)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse trust anchor certificate: %w", err)
			}
			roots.AddCert(cert)
		}
		pemBytes = rest
	}
	if len(roots.Subjects()) == 0 {
		return nil, fmt.Errorf("trust anchor file contains no PEM certificates")
	}
	return roots, nil
}

func normalizeRegistrationJSON(reg *registrationJSON) {
	if reg.Response != nil {
		if reg.AttestationObject == "" {
			reg.AttestationObject = reg.Response.AttestationObject
		}
		if reg.ClientDataJSON == "" {
			reg.ClientDataJSON = reg.Response.ClientDataJSON
		}
	}
	if reg.CredentialID == "" {
		reg.CredentialID = firstNonEmpty(reg.RawID, reg.ID)
	}
}

func originFromClientDataJSON(encoded string) (string, error) {
	if encoded == "" {
		return "", fmt.Errorf("origin is required when client_data_json is absent")
	}
	clientDataJSON, err := decodeBase64URL(encoded)
	if err != nil {
		return "", fmt.Errorf("client_data_json must be base64url: %w", err)
	}
	var parsed clientData
	if err := json.Unmarshal(clientDataJSON, &parsed); err != nil {
		return "", fmt.Errorf("failed to parse registration clientDataJSON: %w", err)
	}
	if parsed.Origin == "" {
		return "", fmt.Errorf("registration clientDataJSON origin is empty")
	}
	return parsed.Origin, nil
}

func coseInt(value any) (int64, error) {
	switch v := value.(type) {
	case int64:
		return v, nil
	case uint64:
		if v > uint64(^uint64(0)>>1) {
			return 0, fmt.Errorf("integer overflows int64")
		}
		return int64(v), nil
	case int:
		return int64(v), nil
	default:
		return 0, fmt.Errorf("unexpected integer type %T", value)
	}
}

func decodeBase64URL(value string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("value is empty")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(value)
	}
	if err != nil {
		return nil, err
	}
	if len(decoded) == 0 {
		return nil, fmt.Errorf("decoded value is empty")
	}
	return decoded, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
