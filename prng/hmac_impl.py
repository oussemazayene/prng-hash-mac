"""
HMAC écrit à partir de zéro (RFC 2104 / FIPS 198-1).

    HMAC(K, m) = H( (K' ⊕ opad) || H( (K' ⊕ ipad) || m ) )

    K'   : la clé ramenée à la taille de bloc B du hachage
           (hachée si elle est plus longue que B, puis complétée par des zéros)
    ipad : l'octet 0x36 répété B fois
    opad : l'octet 0x5C répété B fois

Seule la fonction de hachage (SHA-1, SHA-2…) vient de hashlib ; toute la
construction HMAC est faite ici, puis vérifiée contre le module standard
`hmac` et les vecteurs du RFC 4231 dans les tests.
"""

import hashlib

IPAD = 0x36
OPAD = 0x5C


class HMAC:
    """Objet HMAC réutilisable : la clé est préparée une seule fois."""

    def __init__(self, key: bytes, hash_name: str = "sha256"):
        self.hash_name = hash_name
        proto = hashlib.new(hash_name)
        self.block_size = proto.block_size          # 64 pour SHA-256, 128 pour SHA-512
        self.digest_size = proto.digest_size        # 32 pour SHA-256
        if len(key) > self.block_size:              # clé trop longue : on la hache
            key = hashlib.new(hash_name, key).digest()
        key = key.ljust(self.block_size, b"\x00")   # complétée par des zéros
        self._inner = hashlib.new(hash_name, bytes(b ^ IPAD for b in key))
        self._outer = hashlib.new(hash_name, bytes(b ^ OPAD for b in key))

    def digest(self, message: bytes) -> bytes:
        inner = self._inner.copy()                  # état après (K' ⊕ ipad)
        inner.update(message)
        outer = self._outer.copy()                  # état après (K' ⊕ opad)
        outer.update(inner.digest())
        return outer.digest()


def hmac(key: bytes, message: bytes, hash_name: str = "sha256") -> bytes:
    return HMAC(key, hash_name).digest(message)
