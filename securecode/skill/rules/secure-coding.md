# Secure coding (write-time)

Apply these whenever you write or change code, config or scripts. The commit gate checks the same things later;
getting them right now saves a blocked commit. If a request would break one of these, say which and offer the
safe alternative instead of silently complying.

## Credentials
- Never put passwords, API keys, tokens, private keys, signing keys, connection strings with passwords, OAuth
  client secrets or webhook secrets in code, config, tests, prompts, skills or MCP configs. Treat the repository
  as public.
- Read them at runtime from a secret manager (Key Vault, AWS/GCP secret managers, Vault), managed identity or
  environment variables, and add a placeholder such as `${env:API_KEY}` to sample config.
- Watch for names containing password, secret, key, token or auth assigned a long literal, base64 blobs near
  auth code, PEM blocks and URLs with `user:password@`.
- If a real secret is already present, stop and tell the user to rotate it; removing it is not enough.

## Cryptography
- Banned: MD2, MD4, MD5, SHA-0, RC2, RC4, DES, 3DES, Blowfish, static RSA or anonymous Diffie-Hellman key
  exchange, home-made ciphers.
- Avoid in new code: SHA-1, AES-ECB, unauthenticated AES-CBC, RSA with PKCS#1 v1.5 padding.
- Use: AES-256-GCM or ChaCha20-Poly1305; SHA-256 or stronger; ECDHE (X25519 or P-256), with hybrid ML-KEM
  (X25519MLKEM768) where the platform supports it; ECDSA P-256 or RSA 3072+ signatures; TLS 1.2 minimum,
  TLS 1.3 preferred.
- Passwords: Argon2id, scrypt or bcrypt, never a plain hash. Random values for security: the platform CSPRNG
  (`secrets`, `crypto.randomBytes`, `SecureRandom`), never `random` or `Math.random`.
- Keep keys in a KMS or HSM, separate encryption and signing keys, and make algorithm choices configurable.
  In C, use OpenSSL EVP APIs rather than the deprecated low-level `AES_*`, `RSA_*`, `SHA1_*` functions.

## Certificates and TLS
- Never disable certificate or hostname verification (`verify=False`, `rejectUnauthorized: false`,
  `InsecureSkipVerify: true`, trust-all managers), not even "temporarily".
- Do not embed certificates in code; load them from files or a certificate store so they can be rotated.
- When a certificate is added or loaded, ask for it to be checked (`openssl x509 -text -noout -in <file>`):
  not expired, RSA 2048+ or EC P-256+, SHA-2 signature, and self-signed only for development or explicitly
  trusted internal services.

## Explain
When one of these rules changed what you wrote, say so in one line (rule and reason).

---
Adapted and condensed from Project CodeGuard rules `codeguard-1-hardcoded-credentials`,
`codeguard-1-crypto-algorithms` and `codeguard-1-digital-certificates` (https://github.com/project-codeguard/rules).
See `.securecode/skill/rules/NOTICE.md`.
