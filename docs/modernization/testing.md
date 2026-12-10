# Testing

How the crypto-agility refactoring is verified. The strategy comes from the [Project Spec](project-spec.md#testing-strategy); the commands are in [Lifecycle Scripts](lifecycle/lifecycle-scripts.md).

## Regression gates

1. **Baseline test set.** Every test class that passed on the unmodified code (62 classes / 88 tests across 14 modules) must stay green. Existing tests are never edited, only added to. The list is in [`jasypt/docs/baseline-tests.md`](../../jasypt/docs/baseline-tests.md).
2. **Golden vectors.** `org.jasypt.golden.GoldenVectorGenerator` captured ciphertexts and hashes from the pre-refactor code into `jasypt/src/test/resources/golden/` (format in its `README.txt`). `GoldenVectorCompatibilityTest` replays them: deterministic vectors must match byte-for-byte, random-salt vectors must still `decrypt()`/`matches()`. The vector files are never regenerated.
3. **Policy tests.** Built-in profile values equal the legacy `DEFAULT_*` constants and util-class literals; precedence (setter > system property > environment > properties file > built-in) is tested with injected property sources.
4. **Provider-swap tests.** `RecordingCryptoProvider` (core test scope, shared with integration modules through the core test-jar) proves every Cipher, SecretKeyFactory, MessageDigest, SecureRandom and PBE parameter-spec request goes through the SPI. A Bouncy Castle-backed provider interoperates with the JCA provider. `ServiceLoader` and `-Djasypt.crypto.provider` discovery run in forked surefire executions (`*ForkedIT`).
5. **Legacy-fallback tests.** Rotated profiles with a `legacy` list still decrypt/verify old golden data; with an empty list the exceptions are identical to before.
6. **Bypass guard.** `forbiddenapis` with `jasypt/src/build/crypto-signatures.txt` runs at `verify` in all 14 modules. `build-support/crypto-guard-negative-check.sh` (lifecycle script `guard_check`) proves a deliberate `MessageDigest.getInstance` outside `org.jasypt.crypto` fails the build.
7. **Integration modules.** Spring 2/3/3.1/4, Hibernate 3/4/5, Spring Security 2/3/4, Acegi and Wicket 1.3/1.5 rebuild against the new core snapshot with their existing tests unchanged; new Spring namespace and Spring Security fallback tests are added.

## Running the tests

From the repository root, with JDK 8 and Maven 3.9:

```bash
mvn -B -s build-support/maven-settings.xml -Dgpg.skip=true -Dmaven.javadoc.skip=true \
    --fail-at-end -pl "$MVN_REACTOR_PROJECTS" verify
bash build-support/crypto-guard-negative-check.sh
```

Core must be installed (`mvn install`) before the integration modules build, because they use its attached test-jar and `crypto-signatures` artifact.

## Functional (CLI) tests

`.mcode/functional-tests/<milestone>/` holds pytest suites that drive the CLI main classes in the built core jar (`jasypt/target/jasypt-<version>.jar`) to check behavior end to end: unchanged defaults, golden vectors, policy overrides from each source, provider selection, legacy rotation, RFC2307 format-bound profiles, the Spring namespace and the Spring Security fallbacks. Each folder's `java/` directory holds small helper classes (recording and Bouncy Castle providers, a SecurityManager harness) that the tests compile on the fly.

```bash
mvn -B -s build-support/maven-settings.xml -Dgpg.skip=true -Dmaven.javadoc.skip=true -DskipTests -pl "$MVN_REACTOR_PROJECTS" clean install
python3 -m pytest .mcode/functional-tests/<milestone>
```

## Functional test catalog

### Milestone 1 (`.mcode/functional-tests/1/`)

**`test_cli_defaults.py`** (9 tests): Default CLI behaviour must be unchanged after routing salt/IV/registry through the SPI.

- `test_default_encrypt_decrypt_round_trip`
- `test_default_encrypt_is_salted_random`
- `test_aes256_random_iv_round_trip`
- `test_decrypt_wrong_password_reports_error`
- `test_encrypt_missing_password_shows_usage`
- `test_default_digest_verifies`
- `test_sha256_hex_digest_verifies`
- `test_digest_salts_are_random`
- `test_list_algorithms_unchanged`

**`test_golden_vectors.py`** (4 tests): Ciphertexts produced by the UNMODIFIED code (golden vectors) must still decrypt via the CLI.  Only vectors reachable from the CLI are replayed: the CLI uses the default RandomSaltGenerator (salt read from the ciphertext prefix) and NoIvGenerator, so deterministic vectors with fixedMode=included + ivB64=none + provider=default, and random-salt util text vectors (Basic = PBEWithMD5AndDES, Strong = PBEWithMD5AndTripleDES, StandardPBEStringEncryptor default) are used.

- `test_golden_pbe_included_salt_vectors_decrypt`
- `test_golden_util_text_vectors_decrypt`
- `test_golden_pbe_string_default_vectors_decrypt`
- `test_golden_vector_wrong_password_rejected`

**`test_policy_overrides.py`** (16 tests): CryptoPolicy overrides of random.salt / random.iv reach RandomSaltGenerator / RandomIvGenerator through the CLI.  Precedence: sysprop jasypt.crypto.<profile>.<key> > env JASYPT_CRYPTO_<PROFILE>_<KEY> > jasypt-crypto.properties (classpath or -Djasypt.crypto.config) > built-in default.  A recording CryptoProvider (ftrun.FtRecordingCryptoProvider, selected with -Djasypt.crypto.provider) logs every getSecureRandom(<algorithm>) call so the algorithm that actually reached the SPI is observable.

- `test_default_policy_requests_sha1prng`
- `test_sysprop_nativeprng_salt`
- `test_sysprop_bogus_salt_algorithm_fails_init`
- `test_sysprop_empty_value_rejected`
- `test_digest_cli_honours_salt_policy`
- `test_sysprop_random_iv_override`
- `test_sysprop_bogus_random_iv_fails_init`
- `test_env_nativeprng_salt`
- `test_env_bogus_salt_fails_init`
- `test_env_random_iv_override`
- `test_sysprop_beats_env`
- `test_config_file_nativeprng`
- `test_config_file_bogus_fails_init`
- `test_env_beats_config_file`
- `test_missing_config_file_fails_clearly`
- `test_classpath_config_resource`

**`test_provider_selection.py`** (10 tests): CryptoProviders default resolution observed through the CLI: setDefault > -Djasypt.crypto.provider=<FQCN> > ServiceLoader > JcaCryptoProvider.

- `test_custom_provider_via_sysprop_routes_list_algorithms`
- `test_custom_provider_via_sysprop_encrypt_round_trip`
- `test_bad_provider_fqcn_fails_clearly`
- `test_provider_class_not_implementing_spi`
- `test_provider_class_abstract`
- `test_serviceloader_jar_selected`
- `test_serviceloader_provider_used_for_salt`
- `test_sysprop_beats_serviceloader`
- `test_broken_serviceloader_file_fails_clearly`
- `test_no_provider_falls_back_to_jca`

**`test_review_fixes.py`** (13 tests): Gap tests for the milestone-1 code-review fixes, exercised through the CLI.  1. CryptoProviders.obtainSecureRandom (shared by RandomSaltGenerator / RandomIvGenerator):    the random.salt / random.iv policy algorithm reaches the (default or custom) provider,    and an unknown algorithm fails with no fallback, from every policy source. 2. SecurityException while reading a policy/provider source => that source is treated as    unavailable (the next precedence level applies). Exercised with a real Java    SecurityManager and a policy file that grants only selected permissions. The explicit    -Djasypt.crypto.config file and an explicit jasypt.crypto.provider class must still    fail loudly when invalid.

- `test_bogus_salt_with_custom_provider_no_fallback`
- `test_env_bogus_random_iv_fails_init`
- `test_config_file_bogus_random_iv_fails_init`
- `test_config_file_random_iv_override_round_trip`
- `test_digest_env_bogus_salt_fails`
- `test_sm_denied_sysprop_falls_back_to_env`
- `test_sm_denied_env_falls_back_to_config_file`
- `test_sm_all_policy_sources_denied_uses_default`
- `test_sm_denied_provider_sysprop_falls_back_to_serviceloader`
- `test_sm_denied_provider_sysprop_ignores_invalid_class`
- `test_sm_explicit_invalid_provider_still_fails_loudly`
- `test_sm_explicit_config_file_unreadable_fails_loudly`
- `test_sm_explicit_bogus_algorithm_still_fails`

### Milestone 2 (`.mcode/functional-tests/2/`)

**`test_pbe_cli_defaults.py`** (14 tests): PBE CLI behaviour with no policy configured: built-in pbe.default values (PBEWithMD5AndDES, 1000 iterations, 8-byte salt, no IV) and explicit CLI algorithms must behave exactly as before Milestone 2.

- `test_default_round_trip`
- `test_default_salt_is_random`
- `test_builtin_default_is_md5des_1000`
- `test_golden_default_ciphertext_decrypts`
- `test_golden_default_wrong_password_rejected`
- `test_explicit_algorithm_round_trip`
- `test_explicit_md5des_decrypts_with_default`
- `test_explicit_iterations_round_trip`
- `test_hex_output_round_trip`
- `test_unknown_algorithm_fails`
- `test_missing_password_argument`
- `test_pbe_aes256_random_iv_round_trip`
- `test_golden_aes256_ciphertext_decrypts`
- `test_aes256_unknown_iv_generator_class`

**`test_pbe_legacy_fallback.py`** (13 tests): pbe.default 'legacy' list (comma-separated algorithm[:iterations]) observed through the PBE CLIs: decrypt tries the primary config first and only on failure each legacy entry in order; encrypt always uses the primary config.  The old-ciphertext inputs are FIXED (golden vector written by the unmodified code, or ZeroSaltGenerator output), so whether the primary TripleDES attempt fails is identical on every run (no 1/256 padding flakiness).

- `test_rotation_decrypts_old_des_golden_ciphertext`
- `test_without_legacy_old_ciphertext_fails`
- `test_empty_legacy_same_failure`
- `test_rotation_new_encryption_uses_tripledes`
- `test_rotation_round_trip_and_tripledes_readable`
- `test_rotation_fixed_salt_des_ciphertext`
- `test_legacy_with_iterations`
- `test_multiple_legacy_entries`
- `test_legacy_wrong_password_still_fails`
- `test_explicit_cli_algorithm_with_legacy`
- `test_malformed_legacy_rejected`
- `test_legacy_via_env`
- `test_legacy_via_config_file`

**`test_pbe_policy_overrides.py`** (20 tests): pbe.default profile overrides observed through the PBE CLIs.  Precedence: explicit CLI arg > sysprop jasypt.crypto.pbe.default.<key> > env JASYPT_CRYPTO_PBE_DEFAULT_<KEY> > jasypt-crypto.properties (-Djasypt.crypto.config=<path> or classpath) > built-in.  Assertions are deterministic: encryption uses ZeroSaltGenerator so the output for a given (algorithm, iterations, password, plaintext) is fixed and can be compared byte-for-byte with an explicit-argument encryption.

- `test_sysprop_algorithm_changes_default`
- `test_sysprop_algorithm_round_trip`
- `test_sysprop_iterations_changes_default`
- `test_explicit_cli_algorithm_beats_sysprop`
- `test_explicit_cli_iterations_beat_sysprop`
- `test_sysprop_invalid_iterations_rejected`
- `test_sysprop_unknown_algorithm_fails`
- `test_rotated_default_cannot_read_des_without_legacy`
- `test_sysprop_salt_size_for_stream_cipher`
- `test_sysprop_iv_generator_random_enables_aes_iv`
- `test_sysprop_invalid_iv_generator_rejected`
- `test_env_algorithm_changes_default`
- `test_env_iterations_changes_default`
- `test_explicit_cli_algorithm_beats_env`
- `test_pbe_sysprop_beats_env`
- `test_config_file_algorithm_and_iterations`
- `test_pbe_env_beats_config_file`
- `test_explicit_cli_beats_config_file`
- `test_pbe_classpath_config_resource`
- `test_missing_config_file_fails`

**`test_pbe_provider_routing.py`** (11 tests): PBE CLI operations obtain SecretKeyFactory, Ciphers and PBE parameter specs from the CryptoProvider SPI selected with -Djasypt.crypto.provider=<FQCN>.  ftrun2.FtPbeRecordingProvider (compiled in a temp dir) logs every SPI call to the file named by -Dftrun2.log; ftrun2.FtRefusingCipherProvider refuses every Cipher request.

- `test_default_encrypt_routes_through_spi`
- `test_default_decrypt_routes_through_spi`
- `test_explicit_algorithm_and_iterations_reach_spi`
- `test_policy_default_reaches_spi`
- `test_provider_name_passed_as_provider_ref`
- `test_aes256_iv_reaches_parameter_spec`
- `test_legacy_fallback_routes_through_spi`
- `test_fixed_salt_round_trip_with_provider`
- `test_refusing_provider_blocks_encrypt`
- `test_refusing_provider_blocks_decrypt`
- `test_without_provider_property_jca_is_used`

### Milestone 3 (`.mcode/functional-tests/3/`)

**`test_digest_cli_defaults.py`** (9 tests): JasyptStringDigestCLI default behaviour after the digest path moved onto the CryptoProvider SPI / digest.default profile: MD5, 1000 iterations, 8-byte random salt prepended, Base64 output -- verified with an independent python hashlib oracle (no jasypt code involved).

- `test_default_digest_md5_1000_salt8_base64`
- `test_default_digest_salt_is_random`
- `test_zero_salt_digest_equals_oracle`
- `test_explicit_args_sha256_hex_iterations`
- `test_unicode_input_nfc_normalized`
- `test_long_input_boundary`
- `test_unknown_algorithm_reports_error`
- `test_missing_input_shows_usage`
- `test_invalid_iterations_reports_error`

**`test_digest_golden.py`** (4 tests): Digest output with a fixed salt is unchanged from the pre-refactor code: golden vectors (generated from the UNMODIFIED jasypt) replayed through the real JasyptStringDigestCLI (fixed salt via ftrun3.FtGoldenSaltGenerator), the util Digester and the password encryptors (harness).

- `test_golden_string_digests_via_cli`
- `test_golden_util_digester_vectors`
- `test_golden_password_hashes_still_verify`
- `test_rfc2307_sha_matches_oracle`

**`test_digest_legacy_fallback.py`** (12 tests): Legacy fallback for digest/password matches(): with a non-empty `legacy` list, matches()/checkPassword() accept digests produced under the old configuration; digest() always uses the primary; wrong input -> no match; empty legacy list -> old digests no longer match the rotated primary.

- `test_old_md5_digest_matches_after_rotation`
- `test_wrong_input_no_match_with_legacy`
- `test_without_legacy_old_digest_rejected`
- `test_digest_uses_primary_with_legacy_cli`
- `test_new_primary_digest_matches`
- `test_legacy_via_env_and_pooled`
- `test_legacy_entry_with_iterations`
- `test_invalid_legacy_entry_rejected`
- `test_basic_rotated_golden_hashes_still_verify`
- `test_basic_rotated_encrypt_uses_primary`
- `test_basic_rotated_without_legacy_rejects_golden`
- `test_strong_rotated_with_legacy_iterations`

**`test_digest_policy_overrides.py`** (31 tests): digest.default / password.* profile overrides observed through the digest CLI and the harness: system property > environment variable > jasypt-crypto.properties (-Djasypt.crypto.config) > built-in; explicit CLI arguments / setters win.

- `test_sysprop_algorithm_sha256`
- `test_sysprop_iterations`
- `test_sysprop_salt_size`
- `test_sysprop_output_type_hex`
- `test_cli_args_beat_sysprop`
- `test_sysprop_invalid_iterations_rejected`
- `test_sysprop_invalid_output_type_rejected`
- `test_sysprop_unknown_algorithm_fails`
- `test_env_algorithm_sha1`
- `test_env_salt_size_and_iterations`
- `test_sysprop_beats_env`
- `test_cli_arg_beats_env`
- `test_config_file_algorithm_sha512`
- `test_env_beats_config_file`
- `test_cli_arg_beats_config_file`
- `test_missing_config_file_fails_clearly`
- `test_password_basic_sysprop_sha256`
- `test_password_basic_default_unchanged`
- `test_password_strong_default_sha256_100000_salt16`
- `test_password_strong_env_iterations`
- `test_password_configurable_profile_and_explicit_setter`
- `test_configurable_plain_digest_toggle_not_overridden`
- `test_configurable_plain_digest_false_then_sysprop_before_first_use`
- `test_configurable_plain_digest_true_then_sysprop_before_first_use`
- `test_configurable_plain_digest_false_digester_config_beats_profile`
- `test_configurable_plain_digest_true_beats_digester_config`
- `test_configurable_set_plain_digest_after_use_rejected`
- `test_digest_plain_profile_util_digester`
- `test_util_digester_explicit_algorithm_beats_profile`
- `test_select_profile_on_digester`
- `test_unknown_profile_rejected`

**`test_digest_provider_routing.py`** (13 tests): Global provider selection (-Djasypt.crypto.provider / ServiceLoader) and the per-instance override now also serve digests: every MessageDigest used by the digest CLI, Standard/Pooled digesters, util Digester and password encryptors (including RFC2307) is obtained from the CryptoProvider SPI.

- `test_library_hashing_routes_through_global_provider`
- `test_rfc2307_provider_swappable`
- `test_password_check_routes_through_provider`
- `test_sysprop_recording_provider_serves_cli_digest`
- `test_sysprop_swap_provider_changes_cli_output`
- `test_serviceloader_provider_serves_cli_digest`
- `test_sysprop_beats_serviceloader_for_digest`
- `test_provider_name_arg_passed_as_provider_ref`
- `test_unknown_provider_name_reports_error`
- `test_bad_provider_class_fails_digest_clearly`
- `test_no_provider_jca_default`
- `test_set_crypto_provider_on_digester_beats_global`
- `test_crypto_provider_aware_config`

**`test_rfc2307_format_bound.py`** (5 tests): password.rfc2307.* profiles are format-bound: overriding algorithm / iterations / saltSizeBytes / outputType raises EncryptionInitializationException (design decision 1, approach 1); defaults keep the {MD5}/{SMD5}/{SHA}/{SSHA} format; the provider stays swappable (see test_digest_provider_routing).

- `test_format_bound_override_sysprop_rejected`
- `test_format_bound_override_env_rejected_on_check`
- `test_format_bound_override_config_file_rejected`
- `test_same_value_override_accepted`
- `test_rfc2307_default_format`

### Milestone 4 (`.mcode/functional-tests/4/`)

**`test_cli_defaults_unchanged.py`** (6 tests): Defaults and outputs are unchanged after milestone 4: the CLIs with default settings (no policy overrides) behave like the baseline code.

- `test_default_encrypt_decrypt_round_trip`
- `test_default_output_is_des_layout_no_iv`
- `test_default_decrypts_baseline_golden_ciphertext`
- `test_default_decrypt_wrong_password_fails_cleanly`
- `test_default_digest_is_md5_1000_salt8`
- `test_list_algorithms_unchanged`

**`test_pbe_legacy_rotation.py`** (16 tests): PBE legacy fallback across an IV-layout rotation (milestone 4 fix): legacy entries accept algorithm[:iterations[:ivGenerator]] with ivGenerator none|random.  Rotation: pbe.default -> PBEWithHMACSHA512AndAES_256 + ivGenerator=random, legacy=PBEWithMD5AndDES::none. Ciphertexts written by the DEFAULT CLI before the rotation (PBEWithMD5AndDES, no IV) must still decrypt through the CLI after it; new ciphertexts are AES-256 with a random IV.

- `test_pre_rotation_ciphertexts_decrypt_after_rotation`
- `test_baseline_golden_des_ciphertext_after_rotation`
- `test_rotation_via_environment_variables`
- `test_new_ciphertexts_are_aes256_random_iv`
- `test_primary_tried_first_then_legacy`
- `test_without_iv_component_old_ciphertexts_not_reliably_recovered`
- `test_without_iv_component_golden_fails`
- `test_without_legacy_old_ciphertext_fails`
- `test_iterations_and_iv_component`
- `test_legacy_random_iv_entry`
- `test_multiple_entries_mixed`
- `test_malformed_legacy_fails_cleanly`
- `test_malformed_legacy_also_fails_encrypt`
- `test_digest_default_legacy_with_iv_rejected`
- `test_digest_default_legacy_without_iv_accepted`
- `test_password_basic_legacy_with_iv_rejected`

**`test_provider_discovery_bc.py`** (4 tests): CryptoProvider discovery through -Djasypt.crypto.provider=<FQCN> and ServiceLoader (META-INF/services/org.jasypt.crypto.CryptoProvider) with a Bouncy Castle-backed provider, observed through the CLIs.  The BC provider object is NOT registered in java.security.Security, so a BC-only algorithm (PBEWITHSHA256AND256BITAES-CBC-BC) only works when the request is served by the discovered provider.

- `test_bc_only_algorithm_fails_without_provider`
- `test_sysprop_provider_serves_bc_algorithm`
- `test_service_loader_provider_serves_bc_algorithm`
- `test_unknown_provider_class_fails_cleanly`

**`test_security_fallbacks.py`** (5 tests): Spring Security 2/3/4 and Acegi password encoder fallbacks: with no encryptor/digester configured, PasswordEncoder falls back to new BasicPasswordEncryptor() (password.basic profile) and PBEPasswordEncoder to new BasicTextEncryptor() (pbe.basic profile). A system property override of the profile changes the fallback algorithm with no code change.  Driven by FtSecurityHarness with the built module jar + its dependencies. Independent verification: python hashlib recomputes the digests, and the core CLI decrypts the PBE output with an explicit algorithm.

- `test_default_fallback_md5`
- `test_sysprop_override_switches_fallback_to_sha256`
- `test_default_fallback_des`
- `test_sysprop_override_switches_fallback_to_tripledes`
- `test_fallback_without_password_cannot_encode`

**`test_spring_namespace.py`** (14 tests): Spring XML encryption namespace (jasypt-spring3 / spring31 / spring4): new optional "profile" and "crypto-provider" attributes, exercised in a REAL Spring application context (FtSpringHarness, run with the built module jar and its Spring dependencies). Namespace URI and schema location are unchanged.  Independent verification: ciphertexts produced by the Spring beans are decrypted by the core CLI with an explicit algorithm (proves which algorithm the profile selected), digests are recomputed with python hashlib, and FtRecordingProvider beans log every JCA request routed through them.

- `test_context_without_new_attributes_keeps_defaults`
- `test_profile_supplies_algorithm`
- `test_profile_aes256_supplies_algorithm_and_iv`
- `test_explicit_algorithm_wins_over_profile`
- `test_config_bean_wins_over_profile`
- `test_profile_follows_sysprop_override`
- `test_digester_profile_password_strong`
- `test_digester_explicit_algorithm_wins`
- `test_unknown_or_wrong_kind_profile_fails_startup`
- `test_invalid_external_profile_value_fails_startup`
- `test_all_element_kinds_route_through_referenced_provider`
- `test_encryptor_config_provider_and_element_precedence`
- `test_digester_config_provider`
- `test_crypto_provider_unknown_bean_fails_startup`
