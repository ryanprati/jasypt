"""CryptoProviders default resolution observed through the CLI:
setDefault > -Djasypt.crypto.provider=<FQCN> > ServiceLoader > JcaCryptoProvider.
"""
import os

from conftest import CORE_JAR, DECRYPT, ENCRYPT, LIST_ALGOS, run_cli

PROP = "jasypt.crypto.provider"


class TestProviderSystemProperty:

    def test_custom_provider_via_sysprop_routes_list_algorithms(self, ft_build):
        r = run_cli(LIST_ALGOS, ["listAlgorithms.sh"], sysprops={PROP: "ftrun.FtRecordingCryptoProvider"},
                    classpath=CORE_JAR + os.pathsep + ft_build["plain_jar"])
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        assert "FTRUN-RECORDING" in r.stdout          # MessageDigest set from provider
        assert "PBE-FTRUN-RECORDING" in r.stdout      # Cipher set from provider (PBE-filtered)
        assert "PBEWITHMD5ANDDES" in r.stdout and "SHA-256" in r.stdout

    def test_custom_provider_via_sysprop_encrypt_round_trip(self, ft_build, tmp_ft):
        log = str(tmp_ft / "ftrun_provider.log")
        r = run_cli(ENCRYPT, ["verbose=false", "input=provider-rt", "password=pw"],
                    sysprops={PROP: "ftrun.FtRecordingCryptoProvider", "ftrun.log": log},
                    classpath=CORE_JAR + os.pathsep + ft_build["plain_jar"])
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        with open(log) as f:
            assert "RECORDING getSecureRandom SHA1PRNG" in f.read()
        d = run_cli(DECRYPT, ["verbose=false", "input=" + r.stdout.strip(), "password=pw"])
        assert d.stdout.strip() == "provider-rt"

    def test_bad_provider_fqcn_fails_clearly(self):
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"],
                    sysprops={PROP: "com.ftrun.DoesNotExist"})
        assert r.stdout.strip() == ""
        assert ('Cannot use class "com.ftrun.DoesNotExist" specified by system property '
                '"jasypt.crypto.provider" as org.jasypt.crypto.CryptoProvider: class not found') in r.stderr

    def test_provider_class_not_implementing_spi(self):
        r = run_cli(LIST_ALGOS, ["listAlgorithms.sh"], sysprops={PROP: "java.lang.String"})
        assert "DIGEST ALGORITHMS" not in r.stdout
        assert "class does not implement org.jasypt.crypto.CryptoProvider" in r.stderr

    def test_provider_class_abstract(self):
        r = run_cli(DECRYPT, ["verbose=false", "input=AAAAAAAAAAAAAAAAAAAAAA==", "password=pw"],
                    sysprops={PROP: "org.jasypt.crypto.CryptoProvider"})
        assert r.stdout.strip() == ""
        assert "class is abstract" in r.stderr


class TestProviderServiceLoader:

    def test_serviceloader_jar_selected(self, ft_build):
        r = run_cli(LIST_ALGOS, ["listAlgorithms.sh"],
                    classpath=CORE_JAR + os.pathsep + ft_build["svc_jar"])
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        assert "FTRUN-SERVICELOADER" in r.stdout
        assert "PBE-FTRUN-SERVICELOADER" in r.stdout

    def test_serviceloader_provider_used_for_salt(self, ft_build, tmp_ft):
        log = str(tmp_ft / "ftrun_svc.log")
        r = run_cli(ENCRYPT, ["verbose=false", "input=svc-rt", "password=pw"],
                    sysprops={"ftrun.log": log},
                    classpath=CORE_JAR + os.pathsep + ft_build["svc_jar"])
        assert r.returncode == 0 and r.stderr.strip() == "", r.stderr
        with open(log) as f:
            assert "SERVICELOADER getSecureRandom SHA1PRNG" in f.read()
        d = run_cli(DECRYPT, ["verbose=false", "input=" + r.stdout.strip(), "password=pw"])
        assert d.stdout.strip() == "svc-rt"

    def test_sysprop_beats_serviceloader(self, ft_build):
        r = run_cli(LIST_ALGOS, ["listAlgorithms.sh"], sysprops={PROP: "ftrun.FtRecordingCryptoProvider"},
                    classpath=CORE_JAR + os.pathsep + ft_build["svc_jar"])
        assert r.returncode == 0, r.stderr
        assert "FTRUN-RECORDING" in r.stdout
        assert "SERVICELOADER" not in r.stdout

    def test_broken_serviceloader_file_fails_clearly(self, ft_build):
        r = run_cli(ENCRYPT, ["verbose=false", "input=x", "password=pw"],
                    classpath=CORE_JAR + os.pathsep + ft_build["bad_svc_jar"])
        assert r.stdout.strip() == ""
        assert "Could not load org.jasypt.crypto.CryptoProvider implementation declared in " \
               "META-INF/services/org.jasypt.crypto.CryptoProvider" in r.stderr

    def test_no_provider_falls_back_to_jca(self):
        r = run_cli(LIST_ALGOS, ["listAlgorithms.sh"])
        assert r.returncode == 0
        assert "FTRUN" not in r.stdout and "PBEWITHMD5ANDDES" in r.stdout
