"""
Laboratoire PRNG — interface web locale (bibliothèque standard uniquement).

    py app.py              ouvre http://127.0.0.1:8765 dans le navigateur
    py app.py --port 9000  autre port
    py app.py --no-browser

Le serveur n'écoute que sur 127.0.0.1 (votre machine). Arrêt : Ctrl + C.
"""

import argparse
import base64
import json
import math
import os
import random
import threading
import time
import webbrowser
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

from prng import generators, stats, vectors
from prng.drbg import HashDRBG, HMACDRBG
from prng.hmac_impl import hmac, HMAC
from prng.kdf import hkdf, tls12_prf
from prng.weak import clone_from_outputs

try:
    import sys
    sys.stdout.reconfigure(encoding="utf-8")
except (AttributeError, ValueError):
    pass

ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(ROOT, "static")
SESSIONS = {}                      # DRBG ouverts dans l'onglet « Sous le capot »
LOCK = threading.Lock()


def _hex(s, default_len=None):
    s = (s or "").strip().replace(" ", "")
    if not s:
        return os.urandom(default_len) if default_len else b""
    return bytes.fromhex(s)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def api_generators(_):
    return [{k: v for k, v in g.items() if k != "make"} for g in generators.GENERATORS]


def api_generate(req):
    seed = _hex(req.get("seed"), 64)
    n = min(int(req.get("n", 8192)), 65536)
    t = time.perf_counter()
    data = generators.generate(req["id"], seed, n)
    ms = (time.perf_counter() - t) * 1000
    ones = sum(bin(b).count("1") for b in data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = -sum(c / n * math.log2(c / n) for c in counts if c)
    return {"data": base64.b64encode(data).decode(), "seed": seed.hex(), "ms": round(ms, 2),
            "ones": ones / (8 * n), "entropy": entropy, "hist": counts}


def api_tests(req):
    ids = req.get("ids") or [g["id"] for g in generators.GENERATORS]
    seqs = max(1, min(int(req.get("seqs", 10)), 50))
    n_bytes = 12500                                          # 100 000 bits par séquence
    table = []
    for gid in ids:
        per_test = {}
        for _ in range(seqs):
            data = generators.generate(gid, os.urandom(64), n_bytes)
            for r in stats.run_all(data):
                e = per_test.setdefault(r["key"], {"label": r["label"], "passed": 0, "p": []})
                e["passed"] += r["pass"]
                e["p"].append(r["p"])
        table.append({"id": gid, "label": generators.BY_ID[gid]["label"],
                      "tests": [{"key": k, "label": v["label"], "passed": v["passed"],
                                 "p_mean": sum(v["p"]) / seqs, "p_min": min(v["p"])}
                                for k, v in per_test.items()]})
    p = 1 - stats.ALPHA
    threshold = p - 3 * math.sqrt(p * (1 - p) / seqs)        # SP 800-22 §4.2.1
    return {"seqs": seqs, "bits": 8 * n_bytes, "min_pass": math.ceil(threshold * seqs), "table": table}


def api_drbg(req):
    sid, op = req.get("session", "default"), req["op"]
    with LOCK:
        if op == "instantiate":
            cls = HMACDRBG if req.get("type", "hmac") == "hmac" else HashDRBG
            d = cls("sha256", reseed_interval=int(req.get("interval", 2 ** 48)))
            d.instantiate(_hex(req.get("entropy"), 32), _hex(req.get("nonce"), 16),
                          (req.get("pers") or "").encode())
            SESSIONS[sid] = d
        else:
            d = SESSIONS.get(sid)
            if d is None:
                return {"error": "Instanciez d'abord le générateur."}
            before = len(d.trace)
            if op == "generate":
                out = d.generate(int(req.get("n", 32)), (req.get("add") or "").encode(),
                                 prediction_resistance=bool(req.get("pr")))
                for t in reversed(d.trace):
                    if t["step"] in ("generate", "hashgen"):
                        t["output"] = out.hex()
                        break
            elif op == "reseed":
                d.reseed(_hex(req.get("entropy"), 32), (req.get("add") or "").encode())
            d.trace[before]["first"] = True
        return {"type": d.name, "state": d.state(), "trace": d.trace}


def api_attack_mt(_):
    victim = random.Random(os.urandom(32))                    # graine inconnue de l'attaquant
    observed = [victim.getrandbits(32) for _ in range(624)]
    t = time.perf_counter()
    clone = clone_from_outputs(observed)
    ms = (time.perf_counter() - t) * 1000
    predicted = [clone.next32() for _ in range(12)]
    actual = [victim.getrandbits(32) for _ in range(12)]
    token_pred = "".join(f"{clone.next32():08x}" for _ in range(4))
    token_real = "".join(f"{victim.getrandbits(32):08x}" for _ in range(4))
    return {"observed": observed, "predicted": predicted, "actual": actual, "ms": round(ms, 2),
            "token_pred": token_pred, "token_real": token_real}


def api_attack_state(_):
    """Compromission de l'état d'un HMAC_DRBG : passé protégé, futur exposé jusqu'au reseed."""
    victim = HMACDRBG("sha256").instantiate()
    past = victim.generate(16)
    stolen = dict(victim.state())                             # l'attaquant lit K et V en mémoire
    attacker = HMACDRBG("sha256")
    attacker.K, attacker.V = bytes.fromhex(stolen["K"]), bytes.fromhex(stolen["V"])
    attacker.instantiated, attacker.reseed_counter = True, victim.reseed_counter
    future_pred, future_real = attacker.generate(16), victim.generate(16)
    victim.reseed()                                           # aléa frais (inconnu de l'attaquant)
    after_pred, after_real = attacker.generate(16), victim.generate(16)
    return {"past": past.hex(), "K": stolen["K"], "V": stolen["V"],
            "future_pred": future_pred.hex(), "future_real": future_real.hex(),
            "after_pred": after_pred.hex(), "after_real": after_real.hex()}


def api_vectors(req):
    return vectors.run(per_block=None if req.get("full") else 1)


def api_kat(_):
    """Valeurs de référence publiées (known-answer tests)."""
    eps = ("1100100100001111110110101010001000100001011010001100001000110100"
           "110001001100011001100010100010111000")
    checks = [
        ("HMAC-SHA-256", "RFC 4231, cas 1",
         hmac(b"\x0b" * 20, b"Hi There").hex().startswith("b0344c61d8db38535ca8afceaf0bf12b")),
        ("HMAC-SHA-256", "RFC 4231, cas 2",
         hmac(b"Jefe", b"what do ya want for nothing?").hex().startswith("5bdcc146bf60754e6a042426")),
        ("HKDF-SHA-256", "RFC 5869, cas 1",
         hkdf(b"\x0b" * 22, bytes(range(13)), bytes(range(0xF0, 0xFA)), 42).hex().startswith("3cb25f25faacd57a90434f64")),
        ("PRF TLS 1.2", "vecteur IETF / OpenSSL",
         tls12_prf(bytes.fromhex("9bbe436ba940f017b17652849a71db35"), b"test label",
                   bytes.fromhex("a0ba9f936cda311827a6f796ffd5198c"), 100).hex().startswith("e3f229ba727be17b")),
        ("Test de fréquence", "SP 800-22 §2.1.8 : 0,109599", round(stats.frequency(eps), 6) == 0.109599),
        ("Test des séries", "SP 800-22 §2.3.8 : 0,500798", round(stats.runs(eps), 6) == 0.500798),
        ("Entropie approchée", "SP 800-22 §2.12.8 : 0,235301", round(stats.approximate_entropy(eps, 2), 6) == 0.235301),
        ("Sommes cumulées", "SP 800-22 §2.13.8 : 0,219194", round(stats.cumulative_sums(eps), 6) == 0.219194),
    ]
    return [{"name": a, "ref": b, "ok": bool(c)} for a, b, c in checks]


def api_bench(_):
    rows = []
    for g in generators.GENERATORS:
        if not g["crypto"] or g["id"] == "urandom":         # on compare les constructions cryptographiques
            continue
        gen = g["make"](os.urandom(64))
        n = 65536 if g["id"] not in ("hkdf", "tls_prf") else 16384
        t = time.perf_counter()
        gen.generate(n)
        dt = time.perf_counter() - t
        rows.append({"label": g["label"], "mbps": round(n / dt / 1e6, 2), "crypto": g["crypto"]})
    return rows


ROUTES = {"/api/generators": api_generators, "/api/generate": api_generate, "/api/tests": api_tests,
          "/api/drbg": api_drbg, "/api/attack/mt": api_attack_mt, "/api/attack/state": api_attack_state,
          "/api/vectors": api_vectors, "/api/kat": api_kat, "/api/bench": api_bench}


class Handler(SimpleHTTPRequestHandler):

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=STATIC, **kw)

    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        fn = ROUTES.get(self.path)
        if not fn:
            return self._json({"error": "introuvable"}, 404)
        try:
            length = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(length) or b"{}")
            self._json(fn(req))
        except Exception as e:                                # affiché dans l'interface
            self._json({"error": str(e)}, 400)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    url = f"http://127.0.0.1:{args.port}"
    print(f"Laboratoire PRNG prêt : {url}   (Ctrl + C pour arrêter)")
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt.")


if __name__ == "__main__":
    main()
