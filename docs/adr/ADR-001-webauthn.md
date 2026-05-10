# ADR-001: WebAuthn P-256 event signatures

## Status

Accepted

## Context

MPCium verifies two event-signing roles before a node processes keygen,
signing, or resharing work:

- the event initiator configured by `event_initiator_*`;
- optional authorizers configured under `authorization.authorizer_public_keys`.

Both roles sign the same canonical MPCium message bytes for their role. WebAuthn
support must preserve that model while allowing a browser-mediated P-256
authenticator to produce the ECDSA signature.

## Decisions

MPCium supports a new `webauthn-p256` algorithm for initiators and authorizers.
The signature field carries a CBOR envelope containing the WebAuthn
`authenticatorData`, `clientDataJSON`, and DER ECDSA signature.

MPCium does not hardcode a production `rp.id`. Each deployment must choose and
commit to a stable HTTPS parent domain, such as `auth.example.com`, then set it
in `event_initiator_rp_id` or the authorizer `rp_id`. This is intentional for a
reusable project: credentials are permanently scoped to the relying-party ID
chosen at registration, and a repository-wide default would either be unusable
or unsafe for most operators.

Attestation verification is configurable in operator tooling. Authorizer
registration defaults to requiring attestation because authorizers are privileged
co-signers and operators often need to constrain the acceptable authenticator
class. Initiator registration can opt out when the deployment values portability
over device provenance. MPCium nodes do not need attestation material at runtime;
they verify only assertions against configured public keys, RP IDs, origins, and
user-verification policy.

The runtime verifier is custom code in `pkg/webauthn`, not
`github.com/go-webauthn/webauthn`. The Go WebAuthn libraries are designed around
stateful registration and login sessions, while MPCium needs stateless assertion
verification over already-registered public keys. A small custom verifier keeps
the security-critical checks direct and auditable.

## Consequences

Existing `ed25519` and `p256` deployments are unchanged.

Operators must preserve their chosen `rp.id` for the life of registered
credentials. Moving from `localhost` to a production domain, or between sibling
domains, requires re-registration.

The verifier rejects high-S ECDSA signatures and non-canonical DER encodings so
the same WebAuthn assertion cannot be rebroadcast under a different byte
representation.
