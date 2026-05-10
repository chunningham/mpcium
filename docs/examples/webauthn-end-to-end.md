# WebAuthn End-to-End Example

This walkthrough uses `webauthn-p256` for both the event initiator and a
mandatory authorizer. Replace `auth.example.com` with the permanent RP ID chosen
for your deployment.

## 1. Host the Pages

Serve these static pages from `https://auth.example.com`:

- `web/registration/index.html`
- `web/signing/index.html`

Local testing can use `http://localhost`, but localhost credentials cannot move
to production.

## 2. Register the Initiator

Open the registration page, enter `auth.example.com`, complete the authenticator
gesture, and copy the registration JSON.

Configure the initiator fields:

```yaml
event_initiator_algorithm: "webauthn-p256"
event_initiator_pubkey: "04..."
event_initiator_credential_id: "..."
event_initiator_rp_id: "auth.example.com"
event_initiator_origin: "https://auth.example.com"
event_initiator_require_uv: true
```

## 3. Register the Authorizer

Register a separate credential for `authorizer1`, then run:

```bash
mpcium generate-authorizer \
  --name authorizer1 \
  --algorithm webauthn-p256 \
  --rp-id auth.example.com \
  --origin https://auth.example.com \
  --trust-anchor ./trusted-attestation-roots.pem
```

Paste the registration JSON. Add the generated YAML to the node config:

```yaml
authorization:
  enabled: true
  required_authorizers:
    - authorizer1
  authorizer_public_keys:
    authorizer1:
      algorithm: "webauthn-p256"
      public_key: "04..."
      credential_id: "..."
      rp_id: "auth.example.com"
      origin: "https://auth.example.com"
      require_user_verification: true
```

## 4. Restart Nodes

Restart or redeploy every MPCium node with the same updated config.

## 5. Sign a Keygen Event

Create an unsigned keygen event:

```json
{
  "wallet_id": "wallet-1"
}
```

Open the signing page as the initiator, select `Initiator`, paste the initiator
credential ID and event JSON, inspect the hash, and sign. Put the returned
`signature_field` into the event's `signature` field.

Open the signing page as `authorizer1`, select `Authorizer`, paste the
authorizer credential ID and the event JSON that now includes the initiator
signature, inspect the hash, and sign. Attach the returned value:

```json
{
  "wallet_id": "wallet-1",
  "signature": "<initiator envelope base64>",
  "authorizer_signatures": [
    {
      "authorizer_id": "authorizer1",
      "signature": "<authorizer envelope base64>"
    }
  ]
}
```

Submit the event through the same NATS/operator path used by the deployment.
Nodes verify the WebAuthn initiator first, then the mandatory authorizer.
