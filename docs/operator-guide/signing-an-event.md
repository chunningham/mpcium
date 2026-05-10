# Signing a WebAuthn Event

1. Open `web/signing/index.html` from the configured WebAuthn origin.
2. Select `Initiator` or `Authorizer`.
3. Paste the configured credential ID.
4. Paste the MPCium event JSON.
5. Inspect the operation, wallet ID, and SHA-256 hash.
6. Press `Sign` and complete the authenticator gesture.
7. Copy `signature_field` from the output JSON into the event's `signature`
   field or submit the JSON to an operator-controlled endpoint.

For authorizer signing, the event JSON must already contain the initiator
signature because the authorizer challenge includes that signature through
`types.ComposeAuthorizerRaw`.

The signing page does not decide whether a credential is trusted. MPCium node
configuration remains authoritative.
