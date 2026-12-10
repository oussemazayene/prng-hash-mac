"""
Constructions plus simples « PRF en mode compteur », utilisées dans des protocoles réels.

    HashCounter   : sortie = H(graine ‖ 0) ‖ H(graine ‖ 1) ‖ …      (construction de base)
    HMACCounter   : sortie = HMAC(K, 0) ‖ HMAC(K, 1) ‖ …            (PRF en mode compteur, SP 800-108)
    tls12_prf     : P_SHA256 de TLS 1.2 (RFC 5246, §5)
    hkdf          : HKDF extract-then-expand (RFC 5869), utilisé par TLS 1.3, Signal, WireGuard
"""

import hashlib

from .hmac_impl import HMAC


class HashCounter:
    """PRNG minimal à base de hachage : H(graine ‖ compteur)."""
    name = "Hachage en mode compteur"

    def __init__(self, seed: bytes, hash_name="sha256"):
        self.seed, self.hash_name, self.counter = seed, hash_name, 0

    def generate(self, n_bytes):
        out = b""
        while len(out) < n_bytes:
            out += hashlib.new(self.hash_name, self.seed + self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        return out[:n_bytes]


class HMACCounter:
    """PRF en mode compteur : HMAC(K, compteur)."""
    name = "HMAC en mode compteur"

    def __init__(self, key: bytes, hash_name="sha256"):
        self.mac, self.counter = HMAC(key, hash_name), 0

    def generate(self, n_bytes):
        out = b""
        while len(out) < n_bytes:
            out += self.mac.digest(self.counter.to_bytes(8, "big"))
            self.counter += 1
        return out[:n_bytes]


def p_hash(secret: bytes, seed: bytes, n_bytes: int, hash_name="sha256") -> bytes:
    """
    P_hash de TLS 1.2 :
        A(0) = seed ; A(i) = HMAC(secret, A(i-1))
        sortie = HMAC(secret, A(1) ‖ seed) ‖ HMAC(secret, A(2) ‖ seed) ‖ …
    """
    mac = HMAC(secret, hash_name)
    a, out = seed, b""
    while len(out) < n_bytes:
        a = mac.digest(a)
        out += mac.digest(a + seed)
    return out[:n_bytes]


def tls12_prf(secret: bytes, label: bytes, seed: bytes, n_bytes: int) -> bytes:
    return p_hash(secret, label + seed, n_bytes)


def hkdf_extract(salt: bytes, ikm: bytes, hash_name="sha256") -> bytes:
    """PRK = HMAC(sel, matériel de clé initial) : concentre l'entropie."""
    if not salt:
        salt = b"\x00" * hashlib.new(hash_name).digest_size
    return HMAC(salt, hash_name).digest(ikm)


def hkdf_expand(prk: bytes, info: bytes, n_bytes: int, hash_name="sha256") -> bytes:
    """T(i) = HMAC(PRK, T(i-1) ‖ info ‖ i) : étale la clé sur la longueur voulue."""
    mac = HMAC(prk, hash_name)
    if n_bytes > 255 * mac.digest_size:
        raise ValueError("HKDF : longueur demandée trop grande")
    t, out, i = b"", b"", 1
    while len(out) < n_bytes:
        t = mac.digest(t + info + bytes([i]))
        out += t
        i += 1
    return out[:n_bytes]


def hkdf(ikm: bytes, salt: bytes, info: bytes, n_bytes: int, hash_name="sha256") -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm, hash_name), info, n_bytes, hash_name)
