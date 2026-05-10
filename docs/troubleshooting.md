# Troubleshooting

## WebAuthn Configuration Errors

`event_initiator_rp_id is required when event_initiator_algorithm is webauthn-p256`

Set `event_initiator_rp_id` to the exact relying-party ID used during
registration, such as `auth.example.com`.

`origin must not include a trailing slash`

Use `https://auth.example.com`, not `https://auth.example.com/`.

`credential_id must be base64url`

Paste the credential ID exactly as produced by the registration page. It should
use URL-safe Base64 characters.

`rp_id must be a domain name, not a URL`

Use `auth.example.com`, not `https://auth.example.com`.

`attestation object RP ID hash does not match rp_id`

The pasted registration JSON was created for a different `rp.id`. Re-register
on the correct host or update the config to the intended permanent RP ID.

`clientDataJSON origin does not match expected origin`

The browser registration happened on a different origin than the CLI or config
expects. Check scheme, host, port, and the absence of a trailing slash.

`trust anchor file is required when attestation is required`

Pass `--trust-anchor ./trusted-attestation-roots.pem`, or explicitly disable
attestation verification with `--require-attestation=false`.
