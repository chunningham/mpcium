# Signing algorithms

MPCium verifies event signatures before dispatching keygen, signing, or
resharing work. The verifier sees only canonical message bytes, a configured
public key, and a configured algorithm.

## `ed25519`

The `ed25519` path verifies the event signature directly over the canonical
message bytes with the configured 32-byte Ed25519 public key.

## `p256`

The `p256` path hashes the canonical message bytes with SHA-256 and verifies a
DER-encoded ECDSA signature with the configured P-256 public key. Existing P-256
keys can be configured as hex-encoded PKIX DER. WebAuthn registration output may
also use a hex-encoded uncompressed P-256 point.

## `webauthn-p256`

The `webauthn-p256` path treats the event signature field as a CBOR envelope
containing WebAuthn assertion data. The MPCium canonical message bytes are the
expected WebAuthn challenge.

The verifier:

1. Decodes the CBOR envelope.
2. Parses `clientDataJSON` and requires `type == "webauthn.get"`.
3. Requires `clientDataJSON.origin` to exactly match the configured origin.
4. Base64url-decodes `clientDataJSON.challenge` and compares it to the canonical
   MPCium message bytes.
5. Requires `authenticatorData[:32]` to equal `SHA-256(rp.id)`.
6. Requires the user-presence flag and, when configured, the user-verification
   flag.
7. Verifies the DER ECDSA signature over
   `authenticatorData || SHA-256(clientDataJSON)` using SHA-256.
8. Rejects malformed DER, trailing bytes, and high-S signatures.

```mermaid
sequenceDiagram
    participant Browser
    participant Authenticator
    participant OperatorTooling
    participant MPCiumNode

    OperatorTooling->>Browser: canonical MPCium message bytes
    Browser->>Authenticator: navigator.credentials.get(challenge=msgBytes)
    Authenticator-->>Browser: authenticatorData, clientDataJSON, signature
    Browser-->>OperatorTooling: CBOR envelope
    OperatorTooling->>MPCiumNode: event with signature envelope
    MPCiumNode->>MPCiumNode: decode envelope
    MPCiumNode->>MPCiumNode: verify origin, challenge, rpIdHash, UP/UV
    MPCiumNode->>MPCiumNode: verify P-256 signature
```
