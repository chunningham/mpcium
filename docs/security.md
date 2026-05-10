# Security Notes

## WebAuthn Phishing Resistance

WebAuthn assertions are origin-bound. MPCium verifies the exact
`clientDataJSON.origin` and the RP ID hash inside `authenticatorData`, so an
assertion created for one configured origin cannot be replayed against another.

## Registration Public-Key Substitution

Registration is the ceremony with the highest operator risk. A malicious
registration page can show a plausible public key while substituting a key it
controls in the JSON. WebAuthn does not cryptographically protect the display
step. Use a known-good host and machine, keep the registration page under change
control, and verify the displayed public key out of band before updating
`config.yaml`.

## Signature Counters

MPCium does not track WebAuthn signature counters. Nodes verify independently in
a distributed threshold system, and counter tracking would require shared
mutable state. Some platform passkey implementations also synchronize
credentials across devices and intentionally do not increment counters
consistently. Runtime trust is therefore based on the configured public key,
origin, RP ID, and user-verification policy.

## User Verification Disabled

Setting `require_user_verification: false` accepts assertions with user presence
only. This may be useful for constrained authenticators, but it weakens the
assurance that the human authorizer completed a local biometric or PIN check.
Use `true` for production authorizers unless the operational tradeoff is
explicitly accepted.
