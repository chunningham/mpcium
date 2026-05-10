package identity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"

	"filippo.io/age"
	"github.com/bnb-chain/tss-lib/v2/tss"
	"golang.org/x/term"

	"github.com/fystack/mpcium/pkg/common/pathutil"
	"github.com/fystack/mpcium/pkg/encryption"
	"github.com/fystack/mpcium/pkg/logger"
	"github.com/fystack/mpcium/pkg/security"
	"github.com/fystack/mpcium/pkg/types"
	"github.com/fystack/mpcium/pkg/webauthn"
	"github.com/spf13/viper"
)

// NodeIdentity represents a node's identity information
type NodeIdentity struct {
	NodeName  string `json:"node_name"`
	NodeID    string `json:"node_id"`
	PublicKey string `json:"public_key"`
	CreatedAt string `json:"created_at"`
}

// Store manages node identities
type Store interface {
	// GetPublicKey retrieves a node's public key by its ID
	GetPublicKey(nodeID string) ([]byte, error)
	VerifyInitiatorMessage(msg types.InitiatorMessage) error
	AuthorizeInitiatorMessage(msg types.InitiatorMessage) error
	SignMessage(msg *types.TssMessage) ([]byte, error)
	VerifyMessage(msg *types.TssMessage) error

	SignEcdhMessage(msg *types.ECDHMessage) ([]byte, error)
	VerifySignature(msg *types.ECDHMessage) error

	SetSymmetricKey(peerID string, key []byte)
	GetSymmetricKey(peerID string) ([]byte, error)
	RemoveSymmetricKey(peerID string)
	GetSymetricKeyCount() int
	CheckSymmetricKeyComplete(desired int) bool

	EncryptMessage(plaintext []byte, peerID string) ([]byte, error)
	DecryptMessage(cipher []byte, peerID string) ([]byte, error)
}

type InitiatorKey struct {
	Algorithm types.EventInitiatorKeyType
	Ed25519   []byte
	P256      *ecdsa.PublicKey
	WebAuthn  WebAuthnConfig
}

type WebAuthnConfig struct {
	CredentialID            string
	RPID                    string
	Origin                  string
	RequireUserVerification bool
}

// SignatureAlgorithm represents supported signature algorithms
type SignatureAlgorithm string

const (
	AlgorithmEd25519      SignatureAlgorithm = "ed25519"
	AlgorithmP256         SignatureAlgorithm = "p256"
	AlgorithmWebAuthnP256 SignatureAlgorithm = "webauthn-p256"
)

type AuthorizerID string

// AuthorizerPublicKey represents a single authorizer with their public key and algorithm
type AuthorizerPublicKey struct {
	PublicKey               string             `json:"public_key" mapstructure:"public_key"`
	Algorithm               SignatureAlgorithm `json:"algorithm" mapstructure:"algorithm"`
	CredentialID            string             `json:"credential_id,omitempty" mapstructure:"credential_id"`
	RPID                    string             `json:"rp_id,omitempty" mapstructure:"rp_id"`
	Origin                  string             `json:"origin,omitempty" mapstructure:"origin"`
	RequireUserVerification bool               `json:"require_user_verification,omitempty" mapstructure:"require_user_verification"`
}

type AuthorizationConfig struct {
	Enabled              bool                                 `mapstructure:"enabled"`
	RequiredAuthorizers  []AuthorizerID                       `mapstructure:"required_authorizers"`
	AuthorizerPublicKeys map[AuthorizerID]AuthorizerPublicKey `mapstructure:"authorizer_public_keys"`
}

// AuthorizerConfigEntry represents the raw configuration for an authorizer
type AuthorizerConfigEntry struct {
	PublicKey string `mapstructure:"public_key"`
	Algorithm string `mapstructure:"algorithm"`
}

// fileStore implements the Store interface using the filesystem
type fileStore struct {
	identityDir     string
	currentNodeName string

	// Cache for public keys by node_id
	publicKeys map[string][]byte
	mu         sync.RWMutex

	privateKey           []byte
	initiatorKey         *InitiatorKey
	symmetricKeys        map[string][]byte
	authConfig           AuthorizationConfig
	cachedAuthorizerKeys map[AuthorizerID]any // ed25519.PublicKey or *ecdsa.PublicKey
}

// NewFileStore creates a new identity store
func NewFileStore(identityDir, nodeName string, decrypt bool, agePasswordFile string) (*fileStore, error) {
	if err := os.MkdirAll(identityDir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create identity directory: %w", err)
	}

	privateKeyHex, err := loadPrivateKey(identityDir, nodeName, decrypt, agePasswordFile)
	if err != nil {
		return nil, err
	}

	privateKey, err := hex.DecodeString(privateKeyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid private key format: %w", err)
	}

	initiatorKey, err := loadInitiatorKeys()
	if err != nil {
		return nil, err
	}

	// Load peers.json to validate all nodes have identity files
	peersData, err := os.ReadFile("peers.json")
	if err != nil {
		return nil, fmt.Errorf("failed to read peers.json: %w", err)
	}

	peers := make(map[string]string)
	if err := json.Unmarshal(peersData, &peers); err != nil {
		return nil, fmt.Errorf("failed to parse peers.json: %w", err)
	}

	store := &fileStore{
		identityDir:          identityDir,
		currentNodeName:      nodeName,
		publicKeys:           make(map[string][]byte),
		privateKey:           privateKey,
		initiatorKey:         initiatorKey,
		symmetricKeys:        make(map[string][]byte),
		cachedAuthorizerKeys: make(map[AuthorizerID]any),
	}

	// Check that each node in peers.json has an identity file
	for nodeName, nodeID := range peers {
		identityFileName := fmt.Sprintf("%s_identity.json", nodeName)
		identityFilePath, err := pathutil.SafePath(identityDir, identityFileName)
		if err != nil {
			return nil, fmt.Errorf("invalid identity file path for node %s: %w", nodeName, err)
		}

		data, err := os.ReadFile(identityFilePath)
		if err != nil {
			return nil, fmt.Errorf(
				"missing identity file for node %s (%s): %w",
				nodeName,
				nodeID,
				err,
			)
		}

		var identity NodeIdentity
		if err := json.Unmarshal(data, &identity); err != nil {
			return nil, fmt.Errorf("failed to parse identity file for node %s: %w", nodeName, err)
		}

		// Verify that the nodeID in peers.json matches the one in the identity file
		if identity.NodeID != nodeID {
			return nil, fmt.Errorf(
				"node ID mismatch for %s: %s in peers.json vs %s in identity file",
				nodeName,
				nodeID,
				identity.NodeID,
			)
		}

		key, err := hex.DecodeString(identity.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("invalid public key format for node %s: %w", nodeName, err)
		}

		store.publicKeys[identity.NodeID] = key
	}

	err = store.loadAuthorizationConfig()
	if err != nil {
		return nil, err
	}

	return store, nil
}

func loadInitiatorKeys() (*InitiatorKey, error) {
	// Get algorithm configuration with default
	algorithm := viper.GetString("event_initiator_algorithm")
	if algorithm == "" {
		algorithm = string(types.EventInitiatorKeyTypeEd25519)
	}

	// Validate algorithm
	if !slices.Contains(
		[]string{
			string(types.EventInitiatorKeyTypeEd25519),
			string(types.EventInitiatorKeyTypeP256),
			string(types.EventInitiatorKeyTypeWebAuthnP256),
		},
		algorithm,
	) {
		return nil, fmt.Errorf("invalid algorithm: %s. Must be %s, %s, or %s",
			algorithm,
			types.EventInitiatorKeyTypeEd25519,
			types.EventInitiatorKeyTypeP256,
			types.EventInitiatorKeyTypeWebAuthnP256,
		)
	}

	var initiatorKey *InitiatorKey

	switch algorithm {
	case string(types.EventInitiatorKeyTypeEd25519):
		key, err := loadEd25519InitiatorKey()
		if err != nil {
			return nil, fmt.Errorf("failed to load Ed25519 initiator key: %w", err)
		}
		initiatorKey = &InitiatorKey{
			Algorithm: types.EventInitiatorKeyTypeEd25519,
			Ed25519:   key,
		}
		logger.Info("Loaded Ed25519 initiator public key")

	case string(types.EventInitiatorKeyTypeP256):
		key, err := loadP256InitiatorKey()
		if err != nil {
			return nil, fmt.Errorf("failed to load P-256 initiator key: %w", err)
		}
		initiatorKey = &InitiatorKey{
			Algorithm: types.EventInitiatorKeyTypeP256,
			P256:      key,
		}
		logger.Info("Loaded P-256 initiator public key")

	case string(types.EventInitiatorKeyTypeWebAuthnP256):
		key, webAuthnConfig, err := loadWebAuthnP256InitiatorKey()
		if err != nil {
			return nil, fmt.Errorf("failed to load WebAuthn P-256 initiator key: %w", err)
		}
		initiatorKey = &InitiatorKey{
			Algorithm: types.EventInitiatorKeyTypeWebAuthnP256,
			P256:      key,
			WebAuthn:  webAuthnConfig,
		}
		logger.Info("Loaded WebAuthn P-256 initiator public key")
	}

	return initiatorKey, nil
}

// loadAuthorizationConfig loads and caches the authorization configuration
func (s *fileStore) loadAuthorizationConfig() error {
	var authConfig AuthorizationConfig
	if err := viper.UnmarshalKey("authorization", &authConfig); err != nil {
		return fmt.Errorf("failed to unmarshal authorization config: %w", err)
	}
	s.authConfig = authConfig
	if !authConfig.Enabled {
		return nil
	}

	for id, key := range authConfig.AuthorizerPublicKeys {
		switch key.Algorithm {
		case AlgorithmEd25519:
			pubKeyBytes, err := encryption.ParseEd25519PublicKeyFromHex(key.PublicKey)
			if err != nil {
				return fmt.Errorf("invalid ed25519 public key for authorizer %s: %w", id, err)
			}
			s.cachedAuthorizerKeys[id] = ed25519.PublicKey(pubKeyBytes)

		case AlgorithmP256:
			pubKey, err := encryption.ParseP256PublicKeyFromHex(key.PublicKey)
			if err != nil {
				return fmt.Errorf("invalid P256 public key for authorizer %s: %w", id, err)
			}
			s.cachedAuthorizerKeys[id] = pubKey

		case AlgorithmWebAuthnP256:
			if err := validateAuthorizerWebAuthnConfig(id, key); err != nil {
				return err
			}
			pubKey, err := encryption.ParseP256PublicKeyFromHex(key.PublicKey)
			if err != nil {
				return fmt.Errorf("invalid WebAuthn P-256 public key for authorizer %s: %w", id, err)
			}
			s.cachedAuthorizerKeys[id] = pubKey

		default:
			return fmt.Errorf("unknown algorithm %s for authorizer %s", key.Algorithm, id)
		}
	}

	logger.Info("Loaded authorization config", "authConfig", authConfig)
	return nil
}

// loadEd25519InitiatorKey loads Ed25519 initiator public key
func loadEd25519InitiatorKey() ([]byte, error) {
	pubKeyHex := viper.GetString("event_initiator_pubkey")
	if pubKeyHex == "" {
		return nil, fmt.Errorf("event_initiator_pubkey not found in config")
	}

	key, err := encryption.ParseEd25519PublicKeyFromHex(pubKeyHex)

	if err != nil {
		return nil, fmt.Errorf("failed to decode event_initiator_pubkey as hex: %w", err)
	}

	return key, nil

}

func loadP256InitiatorKey() (*ecdsa.PublicKey, error) {
	pubKeyHex := viper.GetString("event_initiator_pubkey")
	if pubKeyHex == "" {
		return nil, fmt.Errorf("event_initiator_pubkey not found in config")
	}

	// Use the new P256 functions from p256.go
	publicKey, err := encryption.ParseP256PublicKeyFromHex(pubKeyHex)
	if err == nil {
		return publicKey, nil
	}

	// If hex parsing fails, try base64
	publicKey, err = encryption.ParseP256PublicKeyFromBase64(pubKeyHex)
	if err == nil {
		return publicKey, nil
	}

	return nil, fmt.Errorf(
		"failed to decode event_initiator_pubkey as hex or base64: %w",
		err,
	)
}

func loadWebAuthnP256InitiatorKey() (*ecdsa.PublicKey, WebAuthnConfig, error) {
	publicKey, err := loadP256InitiatorKey()
	if err != nil {
		return nil, WebAuthnConfig{}, err
	}

	requiredFields := []string{
		"event_initiator_credential_id",
		"event_initiator_rp_id",
		"event_initiator_origin",
		"event_initiator_require_uv",
	}
	for _, field := range requiredFields {
		if !viper.IsSet(field) {
			return nil, WebAuthnConfig{}, fmt.Errorf("%s is required when event_initiator_algorithm is webauthn-p256", field)
		}
	}

	config := WebAuthnConfig{
		CredentialID:            viper.GetString("event_initiator_credential_id"),
		RPID:                    viper.GetString("event_initiator_rp_id"),
		Origin:                  viper.GetString("event_initiator_origin"),
		RequireUserVerification: viper.GetBool("event_initiator_require_uv"),
	}
	if err := validateWebAuthnConfig("event initiator", config.CredentialID, config.RPID, config.Origin); err != nil {
		return nil, WebAuthnConfig{}, err
	}

	return publicKey, config, nil
}

func validateAuthorizerWebAuthnConfig(id AuthorizerID, key AuthorizerPublicKey) error {
	prefix := fmt.Sprintf("authorization.authorizer_public_keys.%s", id)
	requiredFields := []string{
		"credential_id",
		"rp_id",
		"origin",
		"require_user_verification",
	}
	for _, field := range requiredFields {
		if !viper.IsSet(prefix + "." + field) {
			return fmt.Errorf("%s.%s is required when authorizer %s algorithm is webauthn-p256", prefix, field, id)
		}
	}
	return validateWebAuthnConfig(fmt.Sprintf("authorizer %s", id), key.CredentialID, key.RPID, key.Origin)
}

func validateWebAuthnConfig(label, credentialID, rpID, origin string) error {
	if _, err := decodeBase64URL(credentialID); err != nil {
		return fmt.Errorf("%s credential_id must be base64url: %w", label, err)
	}
	if strings.TrimSpace(rpID) == "" {
		return fmt.Errorf("%s rp_id is required", label)
	}
	if strings.Contains(rpID, "://") || strings.Contains(rpID, "/") {
		return fmt.Errorf("%s rp_id must be a domain name, not a URL", label)
	}
	if strings.TrimSpace(origin) == "" {
		return fmt.Errorf("%s origin is required", label)
	}
	if strings.HasSuffix(origin, "/") {
		return fmt.Errorf("%s origin must not include a trailing slash", label)
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("%s origin is invalid: %w", label, err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return fmt.Errorf("%s origin must include scheme and host", label)
	}
	if parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("%s origin must not include user info, path, query, or fragment", label)
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLocalhost(parsed.Hostname())) {
		return fmt.Errorf("%s origin must use https except for localhost development", label)
	}
	return nil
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

func isLocalhost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// loadPrivateKey loads the private key from file, decrypting if necessary
func loadPrivateKey(identityDir, nodeName string, decrypt bool, agePasswordFile string) (string, error) {
	// Check for encrypted or unencrypted private key
	encryptedKeyFileName := fmt.Sprintf("%s_private.key.age", nodeName)
	unencryptedKeyFileName := fmt.Sprintf("%s_private.key", nodeName)

	encryptedKeyPath, err := pathutil.SafePath(identityDir, encryptedKeyFileName)
	if err != nil {
		return "", fmt.Errorf("invalid encrypted key path for node %s: %w", nodeName, err)
	}

	unencryptedKeyPath, err := pathutil.SafePath(identityDir, unencryptedKeyFileName)
	if err != nil {
		return "", fmt.Errorf("invalid unencrypted key path for node %s: %w", nodeName, err)
	}

	if decrypt {
		// Use the encrypted age file
		if _, err := os.Stat(encryptedKeyPath); err != nil {
			return "", fmt.Errorf("failed to check encrypted private key for node %s at %s: %w",
				nodeName, encryptedKeyPath, err)
		}

		logger.Infof("Using age-encrypted private key for %s", nodeName)

		// Open the encrypted file
		encryptedFile, err := os.Open(encryptedKeyPath)
		if err != nil {
			return "", fmt.Errorf("failed to open encrypted key file: %w", err)
		}
		defer encryptedFile.Close()

		var passphrase string
		if agePasswordFile != "" {
			// Load passphrase from file
			data, err := os.ReadFile(agePasswordFile)
			if err != nil {
				return "", fmt.Errorf("failed to read age key file %s: %w", agePasswordFile, err)
			}
			passphrase = strings.TrimSpace(string(data)) // trim newline if present
			security.ZeroBytes(data)
			logger.Infof("Using passphrase from from file: %s to decrypt node private key", agePasswordFile)
		} else {
			// Prompt for passphrase from terminal
			fmt.Print("Enter passphrase to decrypt private key: ")
			bytePassword, err := term.ReadPassword(int(syscall.Stdin))
			fmt.Println() // newline after prompt
			if err != nil {
				return "", fmt.Errorf("failed to read passphrase: %w", err)
			}
			passphrase = string(bytePassword)
			security.ZeroBytes(bytePassword)
		}

		// Create the identity once, regardless of source
		identity, err := age.NewScryptIdentity(passphrase)
		if err != nil {
			return "", fmt.Errorf("failed to create identity for decryption: %w", err)
		}

		// Decrypt the file
		decrypter, err := age.Decrypt(encryptedFile, identity)
		if err != nil {
			return "", fmt.Errorf("failed to decrypt private key: %w", err)
		}

		// Read the decrypted content
		decryptedData, err := io.ReadAll(decrypter)
		if err != nil {
			return "", fmt.Errorf("failed to read decrypted key: %w", err)
		}

		security.ZeroString(&passphrase)
		return string(decryptedData), nil
	} else {
		// Use the unencrypted private key file
		if _, err := os.Stat(unencryptedKeyPath); err != nil {
			return "", fmt.Errorf("no unencrypted private key found for node %s", nodeName)
		}

		logger.Infof("Using unencrypted private key for %s", nodeName)
		privateKeyData, err := os.ReadFile(unencryptedKeyPath)
		if err != nil {
			return "", fmt.Errorf("failed to read private key file: %w", err)
		}
		return string(privateKeyData), nil
	}
}

// Set SymmetricKey: adds or updates a symmetric key for a given peer ID.
func (s *fileStore) SetSymmetricKey(peerID string, key []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.symmetricKeys[peerID] = key
}

// Get SymmetricKey: retrieves a peer node's dh symmetric-key by its ID
func (s *fileStore) GetSymmetricKey(peerID string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if key, exists := s.symmetricKeys[peerID]; exists {
		return key, nil
	}

	return nil, fmt.Errorf("SymmetricKey key not found for node ID: %s", peerID)
}

func (s *fileStore) RemoveSymmetricKey(peerID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.symmetricKeys, peerID)
}

func (s *fileStore) GetSymetricKeyCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.symmetricKeys)
}

func (s *fileStore) CheckSymmetricKeyComplete(desired int) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.symmetricKeys) == desired
}

// GetPublicKey retrieves a node's public key by its ID
func (s *fileStore) GetPublicKey(nodeID string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if key, exists := s.publicKeys[nodeID]; exists {
		return key, nil
	}

	return nil, fmt.Errorf("public key not found for node ID: %s", nodeID)
}

func (s *fileStore) SignMessage(msg *types.TssMessage) ([]byte, error) {
	// Get deterministic bytes for signing
	msgBytes, err := msg.MarshalForSigning()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal message for signing: %w", err)
	}

	signature := ed25519.Sign(s.privateKey, msgBytes)
	return signature, nil
}

// VerifyMessage verifies a TSS message's signature using the sender's public key
func (s *fileStore) VerifyMessage(msg *types.TssMessage) error {
	if msg.Signature == nil {
		return fmt.Errorf("message has no signature")
	}

	// Get the sender's NodeID
	senderNodeID := partyIDToNodeID(msg.From)

	// Get the sender's public key
	publicKey, err := s.GetPublicKey(senderNodeID)
	if err != nil {
		return fmt.Errorf("failed to get sender's public key: %w", err)
	}

	// Get deterministic bytes for verification
	msgBytes, err := msg.MarshalForSigning()
	if err != nil {
		return fmt.Errorf("failed to marshal message for verification: %w", err)
	}

	// Verify the signature
	if !ed25519.Verify(publicKey, msgBytes, msg.Signature) {
		return fmt.Errorf("invalid signature")
	}

	return nil
}

func (s *fileStore) EncryptMessage(plaintext []byte, peerID string) ([]byte, error) {
	key, err := s.GetSymmetricKey(peerID)
	if err != nil {
		return nil, err
	}

	if key == nil {
		return nil, fmt.Errorf("no symmetric key for peer %s", peerID)
	}

	return encryption.EncryptAESGCMWithNonceEmbed(plaintext, key)
}

func (s *fileStore) DecryptMessage(cipher []byte, peerID string) ([]byte, error) {
	key, err := s.GetSymmetricKey(peerID)

	if err != nil {
		return nil, err
	}

	if key == nil {
		return nil, fmt.Errorf("no symmetric key for peer %s", peerID)
	}
	return encryption.DecryptAESGCMWithNonceEmbed(cipher, key)
}

// Sign ECDH key exchange message
func (s *fileStore) SignEcdhMessage(msg *types.ECDHMessage) ([]byte, error) {
	// Get deterministic bytes for signing
	msgBytes, err := msg.MarshalForSigning()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal message for signing: %w", err)
	}

	signature := ed25519.Sign(s.privateKey, msgBytes)
	return signature, nil
}

// Verify ECDH key exchange message
func (s *fileStore) VerifySignature(msg *types.ECDHMessage) error {
	if msg.Signature == nil {
		return fmt.Errorf("ECDH message has no signature")
	}

	// Get the sender's public key
	senderPk, err := s.GetPublicKey(msg.From)
	if err != nil {
		return fmt.Errorf("failed to get sender's public key: %w", err)
	}

	// Get deterministic bytes for verification
	msgBytes, err := msg.MarshalForSigning()
	if err != nil {
		return fmt.Errorf("failed to marshal message for verification: %w", err)
	}

	// Verify the signature
	if !ed25519.Verify(senderPk, msgBytes, msg.Signature) {
		return fmt.Errorf("invalid signature from %s with public key %s", msg.From, hex.EncodeToString(senderPk))
	}

	return nil
}

func (s *fileStore) VerifyInitiatorMessage(msg types.InitiatorMessage) error {
	algo := s.initiatorKey.Algorithm

	switch algo {
	case types.EventInitiatorKeyTypeEd25519:
		return s.verifyEd25519(msg)
	case types.EventInitiatorKeyTypeP256:
		return s.verifyP256(msg)
	case types.EventInitiatorKeyTypeWebAuthnP256:
		return s.verifyWebAuthnP256(msg)
	}
	return fmt.Errorf("unsupported algorithm: %s", algo)
}

func (s *fileStore) AuthorizeInitiatorMessage(msg types.InitiatorMessage) error {
	if !s.authConfig.Enabled {
		return nil
	}

	sigs := msg.GetAuthorizerSignatures()
	if len(s.authConfig.RequiredAuthorizers) > 0 {
		// Build a map of provided signatures for quick lookup
		providedSigs := make(map[AuthorizerID]types.AuthorizerSignature)
		for _, sig := range sigs {
			providedSigs[AuthorizerID(sig.AuthorizerID)] = sig
		}

		// Verify that ALL required authorizers have provided signatures
		for _, requiredID := range s.authConfig.RequiredAuthorizers {
			if _, ok := providedSigs[requiredID]; !ok {
				return fmt.Errorf("missing required authorizer signature: %s", requiredID)
			}
		}
	}

	// If no signatures provided but none required, that's okay
	if len(sigs) == 0 {
		return nil
	}

	authorizerRaw, err := types.ComposeAuthorizerRaw(msg)
	if err != nil {
		return fmt.Errorf("failed to compose authorizer raw: %w", err)
	}

	// Verify each authorizer signature
	for _, sig := range sigs {
		if err := s.verifyAuthorizerSignature(authorizerRaw, sig); err != nil {
			return fmt.Errorf("authorizer %s verification failed: %w", sig.AuthorizerID, err)
		}
	}

	return nil
}

func (s *fileStore) verifyAuthorizerSignature(raw []byte, sig types.AuthorizerSignature) error {
	authPub, ok := s.cachedAuthorizerKeys[AuthorizerID(sig.AuthorizerID)]
	if !ok {
		return fmt.Errorf("authorizer %s not found in cache", sig.AuthorizerID)
	}

	keyMeta := s.authConfig.AuthorizerPublicKeys[AuthorizerID(sig.AuthorizerID)]
	switch keyMeta.Algorithm {
	case AlgorithmEd25519:
		pub := authPub.(ed25519.PublicKey)
		if !ed25519.Verify(pub, raw, sig.Signature) {
			return fmt.Errorf("ed25519 verification failed for %s", sig.AuthorizerID)
		}

	case AlgorithmP256:
		pub := authPub.(*ecdsa.PublicKey)
		if err := encryption.VerifyP256Signature(pub, raw, sig.Signature); err != nil {
			return fmt.Errorf("p256 verification failed for %s: %w", sig.AuthorizerID, err)
		}

	case AlgorithmWebAuthnP256:
		pub := authPub.(*ecdsa.PublicKey)
		envelope, err := webauthn.DecodeEnvelope(sig.Signature)
		if err != nil {
			return fmt.Errorf("webauthn-p256 envelope decode failed for %s: %w", sig.AuthorizerID, err)
		}
		if err := webauthn.Verify(
			pub,
			keyMeta.RPID,
			keyMeta.Origin,
			raw,
			envelope.AuthenticatorData,
			envelope.ClientDataJSON,
			envelope.Signature,
			keyMeta.RequireUserVerification,
		); err != nil {
			return fmt.Errorf("webauthn-p256 verification failed for %s: %w", sig.AuthorizerID, err)
		}

	default:
		return fmt.Errorf("unsupported algorithm %q for authorizer %s", keyMeta.Algorithm, sig.AuthorizerID)
	}

	return nil
}

func (s *fileStore) getAuthorizerPublicKey(authorizerID string) (*AuthorizerPublicKey, error) {
	publicKey, ok := s.authConfig.AuthorizerPublicKeys[AuthorizerID(authorizerID)]
	if !ok {
		return nil, fmt.Errorf("unknown authorizer ID: %s", authorizerID)
	}
	return &publicKey, nil
}

func (s *fileStore) verifyEd25519(msg types.InitiatorMessage) error {
	msgBytes, err := msg.Raw()
	if err != nil {
		return fmt.Errorf("failed to get raw message data: %w", err)
	}
	signature := msg.Sig()
	if len(signature) == 0 {
		return errors.New("signature is empty")
	}

	if !ed25519.Verify(s.initiatorKey.Ed25519, msgBytes, signature) {
		return fmt.Errorf("invalid signature from initiator")
	}
	return nil
}

func (s *fileStore) verifyP256(msg types.InitiatorMessage) error {
	msgBytes, err := msg.Raw()
	if err != nil {
		return fmt.Errorf("failed to get raw message data: %w", err)
	}
	signature := msg.Sig()

	if s.initiatorKey.P256 == nil {
		return fmt.Errorf("initiator public key for secp256r1 is not set")
	}

	return encryption.VerifyP256Signature(s.initiatorKey.P256, msgBytes, signature)
}

func (s *fileStore) verifyWebAuthnP256(msg types.InitiatorMessage) error {
	msgBytes, err := msg.Raw()
	if err != nil {
		return fmt.Errorf("failed to get raw message data: %w", err)
	}
	if s.initiatorKey.P256 == nil {
		return fmt.Errorf("initiator public key for webauthn-p256 is not set")
	}

	envelope, err := webauthn.DecodeEnvelope(msg.Sig())
	if err != nil {
		return fmt.Errorf("failed to decode webauthn-p256 initiator signature envelope: %w", err)
	}

	return webauthn.Verify(
		s.initiatorKey.P256,
		s.initiatorKey.WebAuthn.RPID,
		s.initiatorKey.WebAuthn.Origin,
		msgBytes,
		envelope.AuthenticatorData,
		envelope.ClientDataJSON,
		envelope.Signature,
		s.initiatorKey.WebAuthn.RequireUserVerification,
	)
}

func partyIDToNodeID(partyID *tss.PartyID) string {
	return strings.Split(string(partyID.KeyInt().Bytes()), ":")[0]
}
