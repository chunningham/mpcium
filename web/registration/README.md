# WebAuthn Registration Page

This directory contains a standalone static registration page for creating
`webauthn-p256` MPCium credentials. Host `index.html` from the HTTPS origin that
matches the deployment's chosen `rp.id`.

WebAuthn credentials are scoped permanently to the RP ID. A credential created
for `localhost` is useful for local testing only and will not work for
`auth.example.com`.

The page parses the browser attestation object locally and displays:

- `credential_id`
- uncompressed P-256 `public_key`
- `rp_id`
- `origin`
- `attestation_object`
- `client_data_json`

The operator must verify the displayed public key before pasting it into
`config.yaml`. A malicious registration page can substitute its own key while
showing plausible output; WebAuthn does not provide a cryptographic fix for that
registration ceremony risk. Use a known-good machine and out-of-band review for
production authorizers.
