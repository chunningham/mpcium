# Configuration

## Event Initiator

`event_initiator_algorithm` controls how nodes verify the event initiator
signature.

| Algorithm | Required fields |
| --- | --- |
| `ed25519` | `event_initiator_pubkey` as a 32-byte hex Ed25519 public key. |
| `p256` | `event_initiator_pubkey` as hex or base64 PKIX DER P-256 public key. |
| `webauthn-p256` | `event_initiator_pubkey`, `event_initiator_credential_id`, `event_initiator_rp_id`, `event_initiator_origin`, `event_initiator_require_uv`. |

WebAuthn initiator example:

```yaml
event_initiator_algorithm: "webauthn-p256"
event_initiator_pubkey: "04abc123..."
event_initiator_credential_id: "AQIDBAUG"
event_initiator_rp_id: "auth.example.com"
event_initiator_origin: "https://auth.example.com"
event_initiator_require_uv: true
```

`event_initiator_origin` must exactly match the browser origin string returned
in `clientDataJSON`, for example `https://auth.example.com` without a trailing
slash.

## Authorization

Authorization is optional. When enabled, each entry under
`authorization.authorizer_public_keys` declares one trusted authorizer.

| Field | `ed25519` | `p256` | `webauthn-p256` |
| --- | --- | --- | --- |
| `algorithm` | required | required | required |
| `public_key` | required, 32-byte hex | required, PKIX DER hex | required, uncompressed P-256 hex point |
| `credential_id` | unused | unused | required, base64url |
| `rp_id` | unused | unused | required, domain name |
| `origin` | unused | unused | required, exact browser origin |
| `require_user_verification` | unused | unused | required boolean |

WebAuthn authorizer example:

```yaml
authorization:
  enabled: true
  required_authorizers:
    - authorizer1
  authorizer_public_keys:
    authorizer1:
      algorithm: "webauthn-p256"
      public_key: "04abc123..."
      credential_id: "AQIDBAUG"
      rp_id: "auth.example.com"
      origin: "https://auth.example.com"
      require_user_verification: true
```

## WebAuthn RP ID

The WebAuthn `rp.id` is permanent for a credential. A credential registered for
`localhost` cannot be used for `auth.example.com`, and a credential registered
for `auth.example.com` cannot be used for `wallet.example.com`.

MPCium deliberately has no hardcoded production `rp.id`. Choose a stable HTTPS
parent domain for each deployment before registering credentials.
