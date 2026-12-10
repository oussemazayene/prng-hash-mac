"""
Tests unitaires.   Depuis le dossier du projet :   py -m unittest -v
"""

import hashlib
import hmac as std_hmac
import os
import random
import unittest

from prng.drbg import HashDRBG, HMACDRBG
from prng.hmac_impl import hmac
from prng.kdf import hkdf, tls12_prf
from prng.weak import LCG, clone_from_outputs, temper, untemper
from prng import stats, vectors

# Exemple « ε » de 100 bits utilisé tout au long de NIST SP 800-22
EPS = ("1100100100001111110110101010001000100001011010001100001000110100"
       "110001001100011001100010100010111000")


class TestHMAC(unittest.TestCase):

    def test_rfc4231_case1(self):
        self.assertEqual(hmac(b"\x0b" * 20, b"Hi There").hex(),
                         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

    def test_rfc4231_case2(self):
        self.assertEqual(hmac(b"Jefe", b"what do ya want for nothing?").hex(),
                         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    def test_matches_standard_library(self):
        for h in ("sha1", "sha256", "sha512"):
            for key in (b"", os.urandom(16), os.urandom(300)):          # 300 > taille de bloc
                for msg in (b"", os.urandom(1000)):
                    self.assertEqual(hmac(key, msg, h), std_hmac.new(key, msg, h).digest())


class TestDRBGConformance(unittest.TestCase):

    def test_all_nist_vectors(self):
        r = vectors.run()
        self.assertGreater(r["total"], 8000)
        self.assertEqual(r["ok"], r["total"], f"{r['total'] - r['ok']} vecteurs en échec")


class TestDRBGBehaviour(unittest.TestCase):

    def test_deterministic_for_same_seed(self):
        for cls in (HashDRBG, HMACDRBG):
            a = cls().instantiate(b"e" * 32, b"n" * 16).generate(64)
            b = cls().instantiate(b"e" * 32, b"n" * 16).generate(64)
            self.assertEqual(a, b)

    def test_personalization_changes_output(self):
        for cls in (HashDRBG, HMACDRBG):
            a = cls().instantiate(b"e" * 32, b"n" * 16, b"A").generate(32)
            b = cls().instantiate(b"e" * 32, b"n" * 16, b"B").generate(32)
            self.assertNotEqual(a, b)

    def test_state_changes_after_each_call(self):
        d = HMACDRBG().instantiate()
        before = d.state()
        d.generate(32)
        self.assertNotEqual(d.state()["K"], before["K"])
        self.assertNotEqual(d.state()["V"], before["V"])
        self.assertEqual(d.state()["reseed_counter"], 2)

    def test_reseed_resets_counter(self):
        d = HashDRBG().instantiate()
        for _ in range(5):
            d.generate(16)
        d.reseed()
        self.assertEqual(d.reseed_counter, 1)

    def test_reseed_interval_forces_reseed(self):
        calls = []
        src = lambda n: (calls.append(n), os.urandom(n))[1]
        d = HMACDRBG(entropy_source=src, reseed_interval=3).instantiate()
        for _ in range(5):
            d.generate(8)
        self.assertGreater(len(calls), 2)            # instanciation + au moins un reseed

    def test_trace_is_recorded(self):
        d = HMACDRBG().instantiate()
        d.generate(64)
        steps = [t["step"] for t in d.trace]
        self.assertEqual(steps, ["init", "instantiate", "generate", "update"])


class TestKDF(unittest.TestCase):

    def test_hkdf_rfc5869_case1(self):
        okm = hkdf(b"\x0b" * 22, bytes(range(13)), bytes(range(0xF0, 0xFA)), 42)
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db0"
                                    "2d56ecc4c5bf34007208d5b887185865")

    def test_tls12_prf(self):
        # vecteur largement utilisé (IETF), vérifié aussi avec « openssl kdf TLS1-PRF »
        out = tls12_prf(bytes.fromhex("9bbe436ba940f017b17652849a71db35"), b"test label",
                        bytes.fromhex("a0ba9f936cda311827a6f796ffd5198c"), 100)
        self.assertTrue(out.hex().startswith("e3f229ba727be17b8d122620557cd453c2aab21d07c3d495"))
        self.assertTrue(out.hex().endswith("5110fff70187347b66"))


class TestStatistics(unittest.TestCase):
    """Exemples numériques donnés dans NIST SP 800-22 Rev. 1a."""

    def test_frequency(self):
        self.assertAlmostEqual(stats.frequency(EPS), 0.109599, places=6)

    def test_block_frequency(self):
        self.assertAlmostEqual(stats.block_frequency(EPS, M=10), 0.706438, places=6)

    def test_runs(self):
        self.assertAlmostEqual(stats.runs(EPS), 0.500798, places=6)

    def test_cumulative_sums(self):
        self.assertAlmostEqual(stats.cumulative_sums(EPS), 0.219194, places=6)
        self.assertAlmostEqual(stats.cumulative_sums(EPS, reverse=True), 0.114866, places=6)

    def test_approximate_entropy(self):
        self.assertAlmostEqual(stats.approximate_entropy(EPS, m=2), 0.235301, places=6)

    def test_longest_run(self):
        bits = ("11001100000101010110110001001100111000000000001001001101010100010001"
                "001111010110100000001101011111001100111001101101100010110010")
        # la norme annonce 0,180609 (calcul arrondi) ; la valeur exacte est 0,180598
        self.assertAlmostEqual(stats.longest_run(bits), 0.180609, places=4)

    def test_lcg_low_bits_fail(self):
        results = {r["key"]: r["pass"] for r in stats.run_all(LCG(42).generate(12500))}
        self.assertFalse(results["longest_run"])
        self.assertFalse(results["approximate_entropy"])

    def test_hmac_drbg_passes_most(self):
        d = HMACDRBG().instantiate(b"e" * 32, b"n" * 16, b"ENISo")      # graine fixe : test reproductible
        self.assertTrue(all(r["pass"] for r in stats.run_all(d.generate(12500))))


class TestMersenneTwisterAttack(unittest.TestCase):

    def test_untemper_inverts_temper(self):
        for _ in range(1000):
            y = random.getrandbits(32)
            self.assertEqual(untemper(temper(y)), y)

    def test_predict_python_random(self):
        victim = random.Random(os.urandom(16))
        observed = [victim.getrandbits(32) for _ in range(624)]
        clone = clone_from_outputs(observed)
        for _ in range(1000):
            self.assertEqual(clone.next32(), victim.getrandbits(32))


if __name__ == "__main__":
    unittest.main()
