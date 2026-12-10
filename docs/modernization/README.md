# Crypto-Agility Modernization Documentation

Documentation for the Jasypt crypto-agility refactoring: every cryptographic operation now goes through one central, configurable `CryptoProvider`, with algorithms chosen by named `CryptoPolicy` profiles. Defaults and outputs are unchanged.

## Contents

- [Project Spec](project-spec.md): goal, scope, crypto inventory baseline, design decisions and testing strategy.
- Milestones, in delivery order:
  1. [Crypto SPI Foundation, Baseline and Golden Vectors](milestones/milestone-1-crypto-spi-foundation.md)
  2. [PBE Encryption Path Through CryptoProvider](milestones/milestone-2-pbe-encryption-path.md)
  3. [Digest and Password Hashing Path Through CryptoProvider](milestones/milestone-3-digest-password-path.md)
  4. [Bypass Guard, Integration Modules and Inventory Completion](milestones/milestone-4-guard-integration-inventory.md)
- [Testing](testing.md): regression gates, how to run the tests, and the functional (CLI) test catalog.
- Lifecycle: [overview](lifecycle/lifecycle.md) (environment, execution order, health criteria) and [scripts](lifecycle/lifecycle-scripts.md) (exact install, build, run, healthcheck, smoke, test and guard-check commands).
- [Engineering Rules](rules.md): standing rules for changes to this codebase.
- [Project Wiki](wiki/index.md): architecture, SPI and policy contracts, PBE and digest wiring, build and compatibility gates.

## Related files elsewhere in the repository

- `jasypt/docs/crypto-inventory.md`: the complete crypto inventory with weakness flags and routing.
- `jasypt/docs/baseline-tests.md`: the pre-refactor passing test set.
- `jasypt/src/build/crypto-signatures.txt`: the forbidden-API signatures for the bypass guard.
- `build-support/`: Maven settings and the guard negative check.
- `.mcode/functional-tests/`: the functional CLI test suites.
