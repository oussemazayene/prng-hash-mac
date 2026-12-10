"""
Vérification de conformité contre les vecteurs de test officiels du NIST (programme CAVP),
tels qu'ils sont distribués avec OpenSSL (test/recipes/30-test_evp_data/evprand.txt).

10 084 vecteurs : Hash_DRBG et HMAC_DRBG, 7 fonctions de hachage (SHA-1 à SHA-512/256),
avec et sans résistance à la prédiction, avec personnalisation et entrées additionnelles.

Procédure du NIST pour chaque vecteur :
    instantiate(entropie, nonce, perso)
    generate(n, add_A)   -> sortie ignorée
    generate(n, add_B)   -> doit être égale à « Output »
"""

import gzip
import hashlib
import json
import os
import time

from .drbg import HashDRBG, HMACDRBG

VECTOR_FILE = os.path.join(os.path.dirname(__file__), "..", "tests", "vectors", "nist_drbg_vectors.json.gz")


def load_vectors(path=VECTOR_FILE):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def _available(digest):
    try:
        hashlib.new(digest)
        return True
    except ValueError:
        return False


def check_case(block, case):
    h = lambda k: bytes.fromhex(case.get(k, ""))
    cls = HashDRBG if block["type"] == "HASH-DRBG" else HMACDRBG
    pr = block["pr"]
    n = block["bits"] // 8
    d = cls(block["digest"])
    d.instantiate(h("Entropy"), h("Nonce"), h("PersonalisationString"))
    d.generate(n, h("AdditionalInputA"), prediction_resistance=pr,
               pr_entropy=h("EntropyPredictionResistanceA") if pr else None)
    out = d.generate(n, h("AdditionalInputB"), prediction_resistance=pr,
                     pr_entropy=h("EntropyPredictionResistanceB") if pr else None)
    return out.hex() == case["Output"].lower()


def run(per_block=None):
    """Vérifie les vecteurs. per_block=1 : un vecteur par groupe (rapide)."""
    t0 = time.perf_counter()
    summary = {}
    for block in load_vectors():
        if not _available(block["digest"]):
            continue
        key = (block["type"], block["digest"])
        s = summary.setdefault(key, {"type": block["type"], "digest": block["digest"], "ok": 0, "total": 0})
        cases = block["cases"] if per_block is None else block["cases"][:per_block]
        for case in cases:
            s["total"] += 1
            s["ok"] += check_case(block, case)
    rows = sorted(summary.values(), key=lambda r: (r["type"], r["digest"]))
    return {"rows": rows,
            "ok": sum(r["ok"] for r in rows),
            "total": sum(r["total"] for r in rows),
            "seconds": round(time.perf_counter() - t0, 2)}
