package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"time"

	"filippo.io/age"
	"github.com/fystack/mpcium/pkg/common/pathutil"
	"github.com/fystack/mpcium/pkg/encryption"
	"github.com/fystack/mpcium/pkg/types"
	"github.com/fystack/mpcium/pkg/webauthn"
	"github.com/urfave/cli/v3"
)

// AuthorizerIdentity struct to store authorizer metadata
type AuthorizerIdentity struct {
	Name        string `json:"name"`
	Algorithm   string `json:"algorithm,omitempty"`
	PublicKey   string `json:"public_key"`
	CreatedAt   string `json:"created_at"`
	CreatedBy   string `json:"created_by"`
	MachineOS   string `json:"machine_os"`
	MachineName string `json:"machine_name"`
}

// validateAuthorizerName checks if the authorizer name is valid (no spaces, special characters)
func validateAuthorizerName(name string) error {
	if name == "" {
		return fmt.Errorf("name cannot be empty")
	}

	// Only allow alphanumeric characters, hyphens, and underscores
	validNamePattern := regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	if !validNamePattern.MatchString(name) {
		return fmt.Errorf("name can only contain alphanumeric characters, hyphens, and underscores (no spaces or special characters)")
	}

	return nil
}

func generateAuthorizerIdentity(ctx context.Context, c *cli.Command) error {
	name := c.String("name")
	outputDir := c.String("output-dir")
	encrypt := c.Bool("encrypt")
	overwrite := c.Bool("overwrite")
	algorithm := c.String("algorithm")

	// Validate authorizer name
	if err := validateAuthorizerName(name); err != nil {
		return err
	}

	if algorithm == "" {
		algorithm = string(types.EventInitiatorKeyTypeEd25519)
	}

	if !slices.Contains(
		[]string{
			string(types.EventInitiatorKeyTypeEd25519),
			string(types.EventInitiatorKeyTypeP256),
			string(types.EventInitiatorKeyTypeWebAuthnP256),
		},
		algorithm,
	) {
		return fmt.Errorf("invalid algorithm: %s. Must be %s, %s, or %s",
			algorithm,
			types.EventInitiatorKeyTypeEd25519,
			types.EventInitiatorKeyTypeP256,
			types.EventInitiatorKeyTypeWebAuthnP256,
		)
	}

	if algorithm == string(types.EventInitiatorKeyTypeWebAuthnP256) {
		return generateWebAuthnAuthorizerConfig(c, name)
	}

	// Create output directory if it doesn't exist
	if err := os.MkdirAll(outputDir, 0750); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	// Check if files already exist before proceeding
	identityPath := filepath.Join(outputDir, fmt.Sprintf("%s.authorizer.identity.json", name))
	keyPath := filepath.Join(outputDir, fmt.Sprintf("%s.authorizer.key", name))
	encKeyPath := keyPath + ".age"

	// Check for existing identity file
	if _, err := os.Stat(identityPath); err == nil && !overwrite {
		return fmt.Errorf(
			"identity file already exists: %s (use --overwrite to force)",
			identityPath,
		)
	}

	// Check for existing key files
	if _, err := os.Stat(keyPath); err == nil && !overwrite {
		return fmt.Errorf("key file already exists: %s (use --overwrite to force)", keyPath)
	}

	if encrypt {
		if _, err := os.Stat(encKeyPath); err == nil && !overwrite {
			return fmt.Errorf(
				"encrypted key file already exists: %s (use --overwrite to force)",
				encKeyPath,
			)
		}
	}

	// Generate keys based on algorithm
	var keyData encryption.KeyData
	var err error

	if algorithm == string(types.EventInitiatorKeyTypeEd25519) {
		keyData, err = encryption.GenerateEd25519Keys()
	} else if algorithm == string(types.EventInitiatorKeyTypeP256) {
		keyData, err = encryption.GenerateP256Keys()
	}

	if err != nil {
		return fmt.Errorf("failed to generate %s keys: %w", algorithm, err)
	}

	// Get current user
	currentUser, err := user.Current()
	if err != nil {
		return fmt.Errorf("failed to get current user: %w", err)
	}

	// Get hostname
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	// Create Identity object
	identity := AuthorizerIdentity{
		Name:        name,
		Algorithm:   algorithm,
		PublicKey:   keyData.PublicKeyHex,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		CreatedBy:   currentUser.Username,
		MachineOS:   runtime.GOOS,
		MachineName: hostname,
	}

	// Save identity JSON
	identityBytes, err := json.MarshalIndent(identity, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal identity JSON: %w", err)
	}

	if err := os.WriteFile(identityPath, identityBytes, 0600); err != nil {
		return fmt.Errorf("failed to save identity file: %w", err)
	}

	// Handle private key (with optional encryption)
	if encrypt {
		// Use requestPassword function instead of inline password handling
		passphrase, err := requestPassword()
		if err != nil {
			return err
		}

		// Create encrypted key file
		encKeyPath := keyPath + ".age"

		// Validate the encrypted key path for security
		if err := pathutil.ValidateFilePath(encKeyPath); err != nil {
			return fmt.Errorf("invalid encrypted key file path: %w", err)
		}

		outFile, err := os.Create(encKeyPath)
		if err != nil {
			return fmt.Errorf("failed to create encrypted private key file: %w", err)
		}
		defer outFile.Close()

		// Set up age encryption
		recipient, err := age.NewScryptRecipient(passphrase)
		if err != nil {
			return fmt.Errorf("failed to create scrypt recipient: %w", err)
		}

		identityWriter, err := age.Encrypt(outFile, recipient)
		if err != nil {
			return fmt.Errorf("failed to create age encryption writer: %w", err)
		}

		// Write the encrypted private key
		if _, err := identityWriter.Write([]byte(keyData.PrivateKeyHex)); err != nil {
			return fmt.Errorf("failed to write encrypted private key: %w", err)
		}

		if err := identityWriter.Close(); err != nil {
			return fmt.Errorf("failed to finalize age encryption: %w", err)
		}

		fmt.Println("✅ Successfully generated authorizer identity:")
		fmt.Println("- Encrypted Private Key:", encKeyPath)
		fmt.Println("- Identity JSON:", identityPath)
		return nil
	} else {
		fmt.Println("WARNING: You are generating the private key without encryption.")
		fmt.Println("This is less secure. Consider using --encrypt flag for better security.")

		if err := os.WriteFile(keyPath, []byte(keyData.PrivateKeyHex), 0600); err != nil {
			return fmt.Errorf("failed to save private key: %w", err)
		}
	}

	fmt.Println("✅ Successfully generated authorizer identity:")
	fmt.Println("- Private Key:", keyPath)
	fmt.Println("- Identity JSON:", identityPath)
	return nil
}

func generateWebAuthnAuthorizerConfig(c *cli.Command, name string) error {
	rpID := c.String("rp-id")
	if rpID == "" {
		return fmt.Errorf("--rp-id is required for --algorithm webauthn-p256")
	}
	origin := c.String("origin")
	requireUV := c.Bool("require-user-verification")
	requireAttestation := c.Bool("require-attestation")
	trustAnchor := c.String("trust-anchor")
	if requireAttestation && trustAnchor == "" {
		return fmt.Errorf("--trust-anchor is required when --require-attestation is true")
	}

	userID := make([]byte, 32)
	if _, err := rand.Read(userID); err != nil {
		return fmt.Errorf("failed to generate WebAuthn user ID: %w", err)
	}
	userIDText := base64.RawURLEncoding.EncodeToString(userID)

	fmt.Fprintln(os.Stderr, "WebAuthn registration parameters:")
	fmt.Fprintf(os.Stderr, "- rp.id: %s\n", rpID)
	fmt.Fprintf(os.Stderr, "- user.id: %s\n", userIDText)
	fmt.Fprintf(os.Stderr, "- user.name: %s\n", name)
	fmt.Fprintln(os.Stderr, "- pubKeyCredParams: [{\"type\":\"public-key\",\"alg\":-7}]")
	if requireAttestation {
		fmt.Fprintln(os.Stderr, "- attestation: direct")
	} else {
		fmt.Fprintln(os.Stderr, "- attestation: none or direct")
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Paste the registration page JSON, then press Ctrl-D:")

	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		return fmt.Errorf("failed to read registration JSON: %w", err)
	}
	if len(input) == 0 {
		return fmt.Errorf("registration JSON is empty")
	}

	credential, err := webauthn.ParseRegistrationJSON(input, webauthn.RegistrationOptions{
		ExpectedRPID:       rpID,
		ExpectedOrigin:     origin,
		RequireAttestation: requireAttestation,
		TrustAnchorFile:    trustAnchor,
	})
	if err != nil {
		return fmt.Errorf("invalid WebAuthn registration JSON: %w", err)
	}
	if requireUV && !credential.UserVerified {
		return fmt.Errorf("registration did not set the WebAuthn user-verification flag")
	}

	if requireAttestation {
		fmt.Fprintf(os.Stderr, "Attestation verified with format %q.\n", credential.AttestationFormat)
	} else {
		fmt.Fprintf(os.Stderr, "Registration parsed with attestation format %q; attestation was not verified.\n", credential.AttestationFormat)
	}

	fmt.Printf(`authorization:
  enabled: true
  required_authorizers:
    - %s
  authorizer_public_keys:
    %s:
      algorithm: "webauthn-p256"
      public_key: "%s"
      credential_id: "%s"
      rp_id: "%s"
      origin: "%s"
      require_user_verification: %t
`, name, name, credential.PublicKeyHex, credential.CredentialID, credential.RPID, credential.Origin, requireUV)

	return nil
}
