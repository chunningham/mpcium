# WebAuthn Signing Page

This standalone static page asks a registered WebAuthn credential to sign MPCium
event bytes and produces the CBOR envelope used by `webauthn-p256`.

Host it with the same HTTPS requirements as the registration page. For local
testing, `http://localhost` is acceptable; production credentials must be signed
from the configured production origin.

The output JSON contains `signature_field`, a standard Base64 string that can be
placed into an MPCium event's existing `signature` field. The underlying bytes
are the CBOR map documented in `docs/protocol/signature-envelope.md`.

Credential discovery is intentionally not automatic. Provide the credential ID
from config, from the query string, or from browser `localStorage` if the same
browser registered the credential.
