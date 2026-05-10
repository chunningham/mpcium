# `generate-authorizer`

`mpcium generate-authorizer` supports three algorithms:

- `ed25519`: generates an authorizer private key and identity JSON.
- `p256`: generates an authorizer P-256 private key and identity JSON.
- `webauthn-p256`: validates browser registration JSON and prints a config
  stanza. It does not generate a private key.

## WebAuthn Mode

Run:

```bash
mpcium generate-authorizer \
  --name authorizer1 \
  --algorithm webauthn-p256 \
  --rp-id auth.example.com \
  --origin https://auth.example.com \
  --trust-anchor ./trusted-attestation-roots.pem
```

The command prints registration parameters for the browser page:

- `rp.id`
- a random `user.id`
- `user.name`
- COSE algorithm `-7` (`ES256`)

After completing registration in the browser, paste the registration JSON into
stdin and press Ctrl-D. The command parses the attestation object, extracts the
credential ID and COSE public key, checks the RP ID hash and origin, verifies
attestation when configured, then writes YAML to stdout.

## Attestation

`--require-attestation` defaults to `true` for authorizers. When enabled,
`--trust-anchor` is required and must point to a PEM bundle of root certificates
the operator is willing to trust. MPCium does not hardcode vendor roots.

The current verifier supports packed attestation with `x5c` chains and COSE
algorithms `-7` (`ES256`) and `-257` (`RS256`). Use
`--require-attestation=false` to accept registration JSON without validating a
device certificate chain.

## Rotation

WebAuthn has no key-rotation primitive. To rotate an authorizer:

1. Register a new credential with the registration page.
2. Run `generate-authorizer --algorithm webauthn-p256` with the new JSON.
3. Replace the old `public_key` and `credential_id` in `config.yaml`.
4. Restart or redeploy all MPCium nodes with the updated config.
5. Remove the old authenticator from operational use.
