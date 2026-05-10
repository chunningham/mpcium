# WebAuthn signature envelope

For `webauthn-p256`, MPCium carries the WebAuthn assertion in the existing event
`signature` field. The field value is a CBOR map with integer keys:

| Key | Name | Value |
| --- | --- | --- |
| `1` | `authenticatorData` | Raw WebAuthn authenticator data bytes. |
| `2` | `clientDataJSON` | Exact raw JSON bytes returned by the browser. |
| `3` | `signature` | DER-encoded ECDSA P-256 signature bytes. |

The canonical diagnostic form is:

```cbor-diag
{
  1: h'...',
  2: h'...',
  3: h'...'
}
```

When represented in JSON by clients or operator tooling, the CBOR envelope is
base64-encoded because MPCium event signatures are byte fields.

The verifier hashes the exact `clientDataJSON` bytes from key `2`; it does not
re-serialize the parsed JSON. The challenge inside `clientDataJSON` must
base64url-decode to the canonical MPCium message bytes for the role being
verified:

- initiator signature: `msg.Raw()`;
- authorizer signature: `types.ComposeAuthorizerRaw(msg)`.

The envelope must contain exactly keys `1`, `2`, and `3`; missing fields, empty
fields, malformed CBOR, or extra keys are rejected.
