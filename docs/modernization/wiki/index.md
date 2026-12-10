# Project Wiki

Knowledge base for the **crypto-agility-jasypt** project. The project makes the Jasypt Java encryption library crypto-agile: every cryptographic operation goes through one central, configuration-driven `CryptoProvider`. Default algorithms do not change, and existing ciphertexts and hashes must stay readable and verifiable.

## Pages

- [Repository Analysis](repo-analysis.md): module layout, build setup, crypto call sites, tests and dependencies of the `jasypt` repo.
- [Architecture Overview](architecture/architecture-overview.md): target CryptoProvider SPI, CryptoPolicy profiles, precedence rules and the build guard.
- [Crypto SPI and Policy Contracts](crypto/crypto-spi-and-policy.md): exception boundary, provider resolution, policy key vocabulary and env-var mapping, format-bound profiles.
- [PBE Encryptor Wiring](crypto/pbe-encryptor-wiring.md): how the PBE encryptors apply profile defaults, the per-instance provider, `setProfile` and the legacy decryption fallback.
- [Digester and Password Encryptor Wiring](crypto/digest-wiring.md): digest/password profiles, per-instance provider, legacy matching fallback and the format-bound RFC2307 encryptors.
- [Build and Compatibility Gates](build/build-and-compatibility-gates.md): aggregator and settings, dependency deviations, baseline/golden-vector gates, test isolation for global crypto state.
