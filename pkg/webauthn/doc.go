// Package webauthn verifies WebAuthn P-256 assertion signatures for MPCium.
//
// The package implements the stateless verifier path needed by MPCium rather
// than the full WebAuthn registration and login lifecycle. Verification follows
// the Web Authentication Level 2 assertion verification model: parse the client
// data JSON, bind its challenge to MPCium's signed message bytes, check the RP
// ID hash and authenticator flags in authenticator data, and verify the ECDSA
// signature over authenticatorData || SHA-256(clientDataJSON).
//
// See the W3C Web Authentication Level 2 Recommendation, especially sections
// 6.1 (Authenticator Data), 6.5 (Signature Formats), and 7.2 (Verifying an
// Authentication Assertion).
package webauthn
