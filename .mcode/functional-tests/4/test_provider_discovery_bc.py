"""CryptoProvider discovery through -Djasypt.crypto.provider=<FQCN> and
ServiceLoader (META-INF/services/org.jasypt.crypto.CryptoProvider) with a
Bouncy Castle-backed provider, observed through the CLIs.

The BC provider object is NOT registered in java.security.Security, so a
BC-only algorithm (PBEWITHSHA256AND256BITAES-CBC-BC) only works when the
request is served by the discovered provider.
"""
from m4cli import ENCRYPT, decrypt, encrypt, ok, read_log, run_java

PW = "ftrun4-bc-pw"
BC_ALG = "PBEWITHSHA256AND256BITAES-CBC-BC"
BC_CLASS = "org.bouncycastle.jce.provider.BouncyCastleProvider"


class TestBouncyCastleDiscovery:

    def test_bc_only_algorithm_fails_without_provider(self, ft4):
        r = encrypt("x", PW, ["algorithm=" + BC_ALG], classpath=ft4["bc_cp"])
        assert r.stdout.strip() == ""
        assert "ERROR:" in r.stderr, r.stderr

    def test_sysprop_provider_serves_bc_algorithm(self, ft4, log_path):
        props = {"jasypt.crypto.provider": "ftrun4.FtBouncyCastleProvider", "ftrun4.log": log_path}
        e = encrypt("ftrun4-bc-sys", PW, ["algorithm=" + BC_ALG], sysprops=props,
                    classpath=ft4["bc_cp"])
        assert ok(e), e.stderr
        assert "BC getSecretKeyFactory " + BC_ALG in read_log(log_path), read_log(log_path)
        # independent check: the explicit providerClassName (legacy per-instance API) reads it
        d = decrypt(e.stdout.strip(), PW, ["algorithm=" + BC_ALG, "providerClassName=" + BC_CLASS],
                    classpath=ft4["bc_cp"])
        assert ok(d) and d.stdout.strip() == "ftrun4-bc-sys", d.stderr

    def test_service_loader_provider_serves_bc_algorithm(self, ft4, log_path):
        e = encrypt("ftrun4-bc-svc", PW, ["algorithm=" + BC_ALG], sysprops={"ftrun4.log": log_path},
                    classpath=ft4["svc_cp"])
        assert ok(e), e.stderr
        assert "BC getSecretKeyFactory " + BC_ALG in read_log(log_path), read_log(log_path)
        d = decrypt(e.stdout.strip(), PW, ["algorithm=" + BC_ALG], classpath=ft4["svc_cp"])
        assert ok(d) and d.stdout.strip() == "ftrun4-bc-svc", d.stderr

    def test_unknown_provider_class_fails_cleanly(self):
        r = run_java(ENCRYPT, ["verbose=false", "input=x", "password=" + PW],
                     sysprops={"jasypt.crypto.provider": "ftrun4.NoSuchProvider"})
        assert r.stdout.strip() == ""
        assert "ftrun4.NoSuchProvider" in r.stderr, r.stderr
