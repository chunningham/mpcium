package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"

	"github.com/fystack/mpcium/pkg/logger"
	"github.com/mitchellh/mapstructure"
	"github.com/spf13/viper"
)

type AppConfig struct {
	Consul *ConsulConfig `mapstructure:"consul"`
	NATs   *NATsConfig   `mapstructure:"nats"`

	Environment    string `mapstructure:"environment"`
	BadgerPassword string `mapstructure:"badger_password"`
	ChainCodeHex   string `mapstructure:"chain_code"`
}

// Implement masking serializer AppConfig
func (c AppConfig) MarshalJSONMask() string {
	// clone app config
	c.BadgerPassword = strings.Repeat("*", len(c.BadgerPassword))
	c.Consul.Password = strings.Repeat("*", len(c.Consul.Password))
	c.Consul.Token = strings.Repeat("*", len(c.Consul.Token))
	c.NATs.Password = strings.Repeat("*", len(c.NATs.Password))

	bytes, err := json.Marshal(c)
	if err != nil {
		logger.Error("Failed to marshal app config", err)
	}
	return string(bytes)
}

type ConsulConfig struct {
	Address  string `mapstructure:"address"`
	Username string `mapstructure:"username"`
	Password string `mapstructure:"password"`
	Token    string `mapstructure:"token"`
}

type NATsConfig struct {
	URL      string     `mapstructure:"url"`
	Username string     `mapstructure:"username"`
	Password string     `mapstructure:"password"`
	TLS      *TLSConfig `mapstructure:"tls"`
}

type TLSConfig struct {
	ClientCert string `mapstructure:"client_cert"`
	ClientKey  string `mapstructure:"client_key"`
	CACert     string `mapstructure:"ca_cert"`
}

func InitViperConfig(configPath string) {
	if configPath != "" {
		// Use specific config file path
		viper.SetConfigFile(configPath)
	} else {
		// Use default behavior - search for config.yaml in common locations
		viper.SetConfigName("config")         // name of config file (without extension)
		viper.SetConfigType("yaml")           // REQUIRED if the config file does not have the extension in the name
		viper.AddConfigPath(".")              // optionally look for config in the working directory
		viper.AddConfigPath("/etc/mpcium/")   // look for config in /etc/mpcium/
		viper.AddConfigPath("$HOME/.mpcium/") // look for config in home directory
	}
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AutomaticEnv()
	err := viper.ReadInConfig() // Find and read the config file
	if err != nil {             // Handle errors reading the config file
		log.Fatal("Fatal error config file: ", err)
	}

	log.Println("Reading config file:", viper.ConfigFileUsed())
	log.Println("Initialized config successfully!")
}

func LoadConfig() *AppConfig {
	var config AppConfig
	decoderConfig := &mapstructure.DecoderConfig{
		Result:           &config,
		WeaklyTypedInput: true,
		DecodeHook: mapstructure.ComposeDecodeHookFunc(
			mapstructure.StringToTimeDurationHookFunc(),
			mapstructure.StringToSliceHookFunc(","),
		),
	}

	decoder, err := mapstructure.NewDecoder(decoderConfig)
	if err != nil {
		log.Fatal("Failed to create decoder", err)
	}

	if err := decoder.Decode(viper.AllSettings()); err != nil {
		log.Fatal("Failed to decode config", err)
	}

	if err := validateEnvironment(config.Environment); err != nil {
		log.Fatal("Config validation failed:", err)
	}
	if err := validateWebAuthnSettings(); err != nil {
		log.Fatal("Config validation failed:", err)
	}

	return &config
}

func validateEnvironment(environment string) error {
	validEnvironments := []string{"production", "development"}

	for _, validEnv := range validEnvironments {
		if environment == validEnv {
			return nil
		}
	}

	return fmt.Errorf("invalid environment '%s'. Must be one of: %s", environment, strings.Join(validEnvironments, ", "))
}

func validateWebAuthnSettings() error {
	if viper.GetString("event_initiator_algorithm") == "webauthn-p256" {
		required := []string{
			"event_initiator_credential_id",
			"event_initiator_rp_id",
			"event_initiator_origin",
			"event_initiator_require_uv",
		}
		for _, field := range required {
			if !viper.IsSet(field) {
				return fmt.Errorf("%s is required when event_initiator_algorithm is webauthn-p256", field)
			}
		}
		if err := validateWebAuthnCredentialFields(
			"event initiator",
			viper.GetString("event_initiator_credential_id"),
			viper.GetString("event_initiator_rp_id"),
			viper.GetString("event_initiator_origin"),
		); err != nil {
			return err
		}
	}

	for id := range viper.GetStringMap("authorization.authorizer_public_keys") {
		prefix := fmt.Sprintf("authorization.authorizer_public_keys.%s", id)
		if viper.GetString(prefix+".algorithm") != "webauthn-p256" {
			continue
		}
		required := []string{"credential_id", "rp_id", "origin", "require_user_verification"}
		for _, field := range required {
			if !viper.IsSet(prefix + "." + field) {
				return fmt.Errorf("%s.%s is required when authorizer %s algorithm is webauthn-p256", prefix, field, id)
			}
		}
		if err := validateWebAuthnCredentialFields(
			fmt.Sprintf("authorizer %s", id),
			viper.GetString(prefix+".credential_id"),
			viper.GetString(prefix+".rp_id"),
			viper.GetString(prefix+".origin"),
		); err != nil {
			return err
		}
	}

	return nil
}

func validateWebAuthnCredentialFields(label, credentialID, rpID, origin string) error {
	if err := validateBase64URL(credentialID); err != nil {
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

func validateBase64URL(value string) error {
	if value == "" {
		return fmt.Errorf("value is empty")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(value)
	}
	if err != nil {
		return err
	}
	if len(decoded) == 0 {
		return fmt.Errorf("decoded value is empty")
	}
	return nil
}

func isLocalhost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
