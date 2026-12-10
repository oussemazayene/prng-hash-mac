"""
Générateurs déterministes de bits aléatoires (DRBG) du NIST SP 800-90A Rev. 1 :

    Hash_DRBG  (§10.1.1) : fondé sur une fonction de hachage
    HMAC_DRBG  (§10.1.2) : fondé sur HMAC

Chaque générateur suit le cycle de vie de la norme :

    instantiate(entropy, nonce, personnalisation)   -> état initial
    generate(n octets, entrée additionnelle)         -> sortie pseudo-aléatoire
    reseed(entropy, entrée additionnelle)            -> nouvel aléa injecté

Chaque opération est enregistrée dans `self.trace` (valeurs de l'état interne
avant/après), ce qui permet à l'interface de montrer « sous le capot ».
Validés contre les vecteurs de test officiels du NIST (CAVP) : voir tests/.
"""

import hashlib
import os

from .hmac_impl import HMAC

# outlen (bits) et seedlen (bits) du tableau 2 de SP 800-90A
HASH_PARAMS = {
    "sha1":       (160, 440),
    "sha224":     (224, 440),
    "sha256":     (256, 440),
    "sha512_224": (224, 440),
    "sha512_256": (256, 440),
    "sha384":     (384, 888),
    "sha512":     (512, 888),
}

RESEED_INTERVAL = 2 ** 48          # nombre maximal d'appels à generate entre deux reseed


class ReseedRequired(Exception):
    """Le compteur de reseed a atteint la limite : il faut réinjecter de l'aléa."""


def _short(b: bytes, n: int = 16) -> str:
    h = b.hex()
    return h if len(h) <= 2 * n else h[: 2 * n] + "…"


class _DRBG:
    name = "DRBG"

    def __init__(self, hash_name="sha256", entropy_source=os.urandom, reseed_interval=RESEED_INTERVAL):
        if hash_name not in HASH_PARAMS:
            raise ValueError(f"fonction de hachage non prise en charge : {hash_name}")
        self.hash_name = hash_name
        self.outlen = HASH_PARAMS[hash_name][0] // 8          # en octets
        self.entropy_source = entropy_source
        self.reseed_interval = reseed_interval
        self.reseed_counter = 0
        self.trace = []
        self.instantiated = False

    def _log(self, step, **values):
        self.trace.append({"step": step, **{k: (v.hex() if isinstance(v, bytes) else v)
                                            for k, v in values.items()}})

    # -- API commune --------------------------------------------------------
    def instantiate(self, entropy=None, nonce=None, personalization=b""):
        entropy = entropy if entropy is not None else self.entropy_source(self.outlen)
        nonce = nonce if nonce is not None else self.entropy_source(self.outlen // 2)
        self._instantiate(entropy, nonce, personalization)
        self.reseed_counter = 1
        self.instantiated = True
        return self

    def reseed(self, entropy=None, additional=b""):
        entropy = entropy if entropy is not None else self.entropy_source(self.outlen)
        self._reseed(entropy, additional)
        self.reseed_counter = 1

    def generate(self, n_bytes, additional=b"", prediction_resistance=False, pr_entropy=None):
        if not self.instantiated:
            raise RuntimeError("le DRBG doit d'abord être instancié")
        if prediction_resistance or self.reseed_counter > self.reseed_interval:
            # résistance à la prédiction : aléa frais AVANT de produire la sortie
            self.reseed(pr_entropy, additional)
            additional = b""
        out = self._generate(n_bytes, additional)
        self.reseed_counter += 1
        return out


# ===========================================================================
# Hash_DRBG
# ===========================================================================

class HashDRBG(_DRBG):
    """
    État interne : V (seedlen bits), C (constante, seedlen bits), compteur de reseed.

        Instancier : V = Hash_df(entropie || nonce || perso)      C = Hash_df(0x00 || V)
        Générer    : sortie = H(V) || H(V+1) || H(V+2) || …
                     puis  V = V + H(0x03 || V) + C + compteur   (mod 2^seedlen)
    """
    name = "Hash_DRBG"

    def __init__(self, hash_name="sha256", **kw):
        super().__init__(hash_name, **kw)
        self.seedlen = HASH_PARAMS[hash_name][1] // 8          # 55 ou 111 octets
        self.modulus = 1 << (8 * self.seedlen)
        self.V = self.C = b""

    def _H(self, data: bytes) -> bytes:
        return hashlib.new(self.hash_name, data).digest()

    def _hash_df(self, data: bytes, n_bytes: int) -> bytes:
        """Fonction de dérivation (§10.3.1) : étale `data` sur n_bytes octets."""
        out, counter = b"", 1
        bits = (8 * n_bytes).to_bytes(4, "big")
        while len(out) < n_bytes:
            out += self._H(bytes([counter]) + bits + data)
            counter += 1
        return out[:n_bytes]

    def _add(self, *values) -> bytes:
        total = sum(int.from_bytes(v, "big") if isinstance(v, bytes) else v for v in values)
        return (total % self.modulus).to_bytes(self.seedlen, "big")

    def _instantiate(self, entropy, nonce, pers):
        self.V = self._hash_df(entropy + nonce + pers, self.seedlen)
        self.C = self._hash_df(b"\x00" + self.V, self.seedlen)
        self._log("instantiate", V=self.V, C=self.C,
                  note="V = Hash_df(entropie ‖ nonce ‖ perso) ; C = Hash_df(0x00 ‖ V)")

    def _reseed(self, entropy, additional):
        self.V = self._hash_df(b"\x01" + self.V + entropy + additional, self.seedlen)
        self.C = self._hash_df(b"\x00" + self.V, self.seedlen)
        self._log("reseed", V=self.V, C=self.C,
                  note="V = Hash_df(0x01 ‖ V ‖ entropie ‖ add) ; C = Hash_df(0x00 ‖ V)")

    def _generate(self, n_bytes, additional):
        if additional:
            w = self._H(b"\x02" + self.V + additional)
            self.V = self._add(self.V, w)
            self._log("additional", V=self.V, note="V = V + H(0x02 ‖ V ‖ add)")
        # Hashgen : on hache V, V+1, V+2… (mode compteur)
        out, data, blocks = b"", self.V, 0
        while len(out) < n_bytes:
            out += self._H(data)
            data = self._add(data, 1)
            blocks += 1
        out = out[:n_bytes]
        self._log("hashgen", V=self.V, out=out[:32], blocks=blocks,
                  note=f"sortie = H(V) ‖ H(V+1) ‖ … ({blocks} bloc(s))")
        # mise à jour de l'état : rend les sorties passées irrécupérables
        H = self._H(b"\x03" + self.V)
        self.V = self._add(self.V, H, self.C, self.reseed_counter)
        self._log("update", V=self.V, counter=self.reseed_counter + 1,
                  note="V = V + H(0x03 ‖ V) + C + compteur")
        return out

    def state(self):
        return {"V": self.V.hex(), "C": self.C.hex(), "reseed_counter": self.reseed_counter}


# ===========================================================================
# HMAC_DRBG
# ===========================================================================

class HMACDRBG(_DRBG):
    """
    État interne : la clé K et la valeur V (outlen bits chacune), compteur de reseed.

        Update(données) : K = HMAC(K, V ‖ 0x00 ‖ données) ; V = HMAC(K, V)
                          si données ≠ ∅ : K = HMAC(K, V ‖ 0x01 ‖ données) ; V = HMAC(K, V)
        Générer         : V = HMAC(K, V) répété -> sortie ; puis Update(add)
    """
    name = "HMAC_DRBG"

    def __init__(self, hash_name="sha256", **kw):
        super().__init__(hash_name, **kw)
        self.K = self.V = b""

    def _hmac(self, key, data):
        return HMAC(key, self.hash_name).digest(data)

    def _update(self, provided: bytes, label: str):
        self.K = self._hmac(self.K, self.V + b"\x00" + provided)
        self.V = self._hmac(self.K, self.V)
        if provided:
            self.K = self._hmac(self.K, self.V + b"\x01" + provided)
            self.V = self._hmac(self.K, self.V)
        self._log(label, K=self.K, V=self.V,
                  note="Update : K = HMAC(K, V ‖ 0x00 ‖ données) ; V = HMAC(K, V)"
                       + (" ; puis tour 0x01" if provided else ""))

    def _instantiate(self, entropy, nonce, pers):
        self.K = b"\x00" * self.outlen
        self.V = b"\x01" * self.outlen
        self._log("init", K=self.K, V=self.V, note="K = 00…00 ; V = 01…01")
        self._update(entropy + nonce + pers, "instantiate")

    def _reseed(self, entropy, additional):
        self._update(entropy + additional, "reseed")

    def _generate(self, n_bytes, additional):
        if additional:
            self._update(additional, "additional")
        out, blocks = b"", 0
        while len(out) < n_bytes:
            self.V = self._hmac(self.K, self.V)
            out += self.V
            blocks += 1
        out = out[:n_bytes]
        self._log("generate", K=self.K, V=self.V, out=out[:32], blocks=blocks,
                  note=f"V = HMAC(K, V) répété {blocks} fois -> sortie")
        self._update(additional, "update")          # résistance au retour en arrière
        return out

    def state(self):
        return {"K": self.K.hex(), "V": self.V.hex(), "reseed_counter": self.reseed_counter}
