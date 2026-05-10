# Registering a WebAuthn Authorizer

1. Host `web/registration/index.html` on the HTTPS origin chosen for the
   deployment, such as `https://auth.example.com`.
2. Open the page from a known-good machine.
3. Enter the permanent RP ID, for example `auth.example.com`, and the authorizer
   name.
4. Complete the authenticator gesture.
5. Verify the displayed public key out of band.
6. Copy the registration JSON.
7. Run:

```bash
mpcium generate-authorizer \
  --name authorizer1 \
  --algorithm webauthn-p256 \
  --rp-id auth.example.com \
  --origin https://auth.example.com \
  --trust-anchor ./trusted-attestation-roots.pem
```

Paste the JSON and press Ctrl-D. The command prints a YAML stanza for
`config.yaml`.

8. Paste the stanza into the MPCium node config.
9. Restart or redeploy all nodes with the updated config.

For local testing, `localhost` can use HTTP. Do not move a localhost-registered
credential into production; re-register on the production RP ID.
