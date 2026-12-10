"""
Catalogue des générateurs comparés dans l'application, avec une interface commune :
    make(seed: bytes) -> objet avec .generate(n_bytes)
"""

import os
import random

from .drbg import HashDRBG, HMACDRBG
from .kdf import HashCounter, HMACCounter, hkdf, tls12_prf
from .weak import LCG


class _Func:
    def __init__(self, fn):
        self.fn, self.done = fn, 0

    def generate(self, n):
        out = self.fn(self.done + n)[self.done:]
        self.done += n
        return out


class _PyRandom:
    def __init__(self, seed):
        self.r = random.Random(int.from_bytes(seed, "big"))

    def generate(self, n):
        return self.r.getrandbits(8 * n).to_bytes(n, "little") if n else b""


class _URandom:
    def generate(self, n):
        return os.urandom(n)


GENERATORS = [
    {"id": "hmac_drbg", "label": "HMAC_DRBG", "family": "mac", "crypto": True,
     "desc": "NIST SP 800-90A, HMAC-SHA-256. Mise à jour (K, V) après chaque appel.",
     "make": lambda s: HMACDRBG("sha256").instantiate(s[:32], s[32:48], b"ENISo")},
    {"id": "hash_drbg", "label": "Hash_DRBG", "family": "hash", "crypto": True,
     "desc": "NIST SP 800-90A, SHA-256. Sortie = H(V) ‖ H(V+1) ‖ …",
     "make": lambda s: HashDRBG("sha256").instantiate(s[:32], s[32:48], b"ENISo")},
    {"id": "hash_ctr", "label": "Hachage + compteur", "family": "hash", "crypto": True,
     "desc": "Construction de base : H(graine ‖ 0) ‖ H(graine ‖ 1) ‖ …",
     "make": lambda s: HashCounter(s)},
    {"id": "hmac_ctr", "label": "HMAC + compteur", "family": "mac", "crypto": True,
     "desc": "PRF en mode compteur (SP 800-108) : HMAC(K, i).",
     "make": lambda s: HMACCounter(s)},
    {"id": "tls_prf", "label": "PRF de TLS 1.2", "family": "mac", "crypto": True,
     "desc": "P_SHA256 (RFC 5246) : dérivation des clés de session TLS 1.2.",
     "make": lambda s: _Func(lambda n: tls12_prf(s, b"key expansion", b"ENISo", n))},
    {"id": "hkdf", "label": "HKDF", "family": "mac", "crypto": True,
     "desc": "RFC 5869, extract-then-expand. Utilisé par TLS 1.3, Signal, WireGuard.",
     "make": lambda s: _Func(lambda n: b"".join(
         hkdf(s, b"sel", b"ENISo" + i.to_bytes(4, "big"), 8160) for i in range(n // 8160 + 1))[:n])},
    {"id": "mt", "label": "Mersenne Twister", "family": "weak", "crypto": False,
     "desc": "random de Python. Statistiquement bon, mais prévisible après 624 sorties.",
     "make": lambda s: _PyRandom(s)},
    {"id": "lcg", "label": "LCG rand() % 256", "family": "weak", "crypto": False,
     "desc": "Congruentiel linéaire du C. Les bits de poids faible sont périodiques.",
     "make": lambda s: LCG(int.from_bytes(s[:4], "big"))},
    {"id": "urandom", "label": "os.urandom", "family": "system", "crypto": True,
     "desc": "Référence : le générateur du système d'exploitation.",
     "make": lambda s: _URandom()},
]

BY_ID = {g["id"]: g for g in GENERATORS}


def generate(gen_id, seed: bytes, n_bytes: int) -> bytes:
    return BY_ID[gen_id]["make"](seed).generate(n_bytes)
