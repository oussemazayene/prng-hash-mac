"""
Tests statistiques de la suite NIST SP 800-22 Rev. 1a (sélection), écrits à partir de zéro.

Chaque test renvoie une p-valeur : si p ≥ 0,01, la suite est jugée compatible
avec une suite vraiment aléatoire (niveau de signification α = 1 %).

    frequency            : autant de 1 que de 0 ?                        (§2.1)
    block_frequency      : équilibre 0/1 dans chaque bloc de M bits ?    (§2.2)
    runs                 : nombre de « séries » 000/111 normal ?          (§2.3)
    longest_run          : plus longue série de 1 dans des blocs ?       (§2.4)
    approximate_entropy  : fréquence des motifs de m et m+1 bits ?       (§2.12)
    cumulative_sums      : la marche aléatoire s'éloigne-t-elle trop ?   (§2.13)
    byte_chi_square      : les 256 valeurs d'octet sont-elles uniformes ?
"""

import math

ALPHA = 0.01


# ---------------------------------------------------------------------------
# Fonctions spéciales
# ---------------------------------------------------------------------------

def igamc(a, x):
    """Fonction gamma incomplète supérieure régularisée Q(a, x)."""
    if x <= 0:
        return 1.0
    if x < a + 1:                       # développement en série de P(a, x)
        term = total = 1.0 / a
        ap = a
        for _ in range(10000):
            ap += 1
            term *= x / ap
            total += term
            if abs(term) < abs(total) * 1e-15:
                break
        return max(0.0, 1.0 - total * math.exp(-x + a * math.log(x) - math.lgamma(a)))
    # fraction continue de Lentz pour Q(a, x)
    tiny = 1e-300
    b = x + 1 - a
    c = 1 / tiny
    d = 1 / b
    h = d
    for i in range(1, 10000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = tiny if abs(d) < tiny else d
        c = b + an / c
        c = tiny if abs(c) < tiny else c
        d = 1 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-15:
            break
    return math.exp(-x + a * math.log(x) - math.lgamma(a)) * h


def _phi(z):
    """Fonction de répartition de la loi normale centrée réduite."""
    return 0.5 * math.erfc(-z / math.sqrt(2))


def to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def frequency(bits: str):
    n = len(bits)
    s = 2 * bits.count("1") - n
    return math.erfc(abs(s) / math.sqrt(n) / math.sqrt(2))


def block_frequency(bits: str, M=128):
    N = len(bits) // M
    chi2 = 4 * M * sum((bits[i * M:(i + 1) * M].count("1") / M - 0.5) ** 2 for i in range(N))
    return igamc(N / 2, chi2 / 2)


def runs(bits: str):
    n = len(bits)
    pi = bits.count("1") / n
    if abs(pi - 0.5) >= 2 / math.sqrt(n):          # pré-requis du test non rempli
        return 0.0
    v = 1 + sum(1 for i in range(n - 1) if bits[i] != bits[i + 1])
    return math.erfc(abs(v - 2 * n * pi * (1 - pi)) / (2 * math.sqrt(2 * n) * pi * (1 - pi)))


def longest_run(bits: str):
    n = len(bits)
    if n < 6272:                                    # paramètres du tableau §2.4.2
        M, edges, probs = 8, (1, 2, 3, 4), (0.2148, 0.3672, 0.2305, 0.1875)
    elif n < 750000:
        M, edges, probs = 128, (4, 5, 6, 7, 8, 9), (0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124)
    else:
        M, edges, probs = 10000, (10, 11, 12, 13, 14, 15, 16), (0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727)
    N = n // M
    counts = [0] * len(edges)
    for i in range(N):
        longest = max(len(r) for r in bits[i * M:(i + 1) * M].split("0"))
        k = 0 if longest <= edges[0] else len(edges) - 1 if longest >= edges[-1] else edges.index(longest)
        counts[k] += 1
    chi2 = sum((counts[i] - N * probs[i]) ** 2 / (N * probs[i]) for i in range(len(edges)))
    return igamc((len(edges) - 1) / 2, chi2 / 2)


def approximate_entropy(bits: str, m=10):
    n = len(bits)

    def phi(mm):
        if mm == 0:
            return 0.0
        ext = bits + bits[:mm - 1]
        counts = {}
        for i in range(n):
            p = ext[i:i + mm]
            counts[p] = counts.get(p, 0) + 1
        return sum(c / n * math.log(c / n) for c in counts.values())

    apen = phi(m) - phi(m + 1)
    chi2 = 2 * n * (math.log(2) - apen)
    return igamc(2 ** (m - 1), chi2 / 2)


def cumulative_sums(bits: str, reverse=False):
    n = len(bits)
    seq = bits[::-1] if reverse else bits
    s = z = 0
    for b in seq:
        s += 1 if b == "1" else -1
        z = max(z, abs(s))
    sq = math.sqrt(n)
    total1 = sum(_phi((4 * k + 1) * z / sq) - _phi((4 * k - 1) * z / sq)
                 for k in range(int((-n / z + 1) // 4), int((n / z - 1) // 4) + 1))
    total2 = sum(_phi((4 * k + 3) * z / sq) - _phi((4 * k + 1) * z / sq)
                 for k in range(int((-n / z - 3) // 4), int((n / z - 1) // 4) + 1))
    return 1 - total1 + total2


def byte_chi_square(data: bytes):
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    expected = len(data) / 256
    chi2 = sum((c - expected) ** 2 / expected for c in counts)
    return igamc(255 / 2, chi2 / 2)


TESTS = [
    ("frequency", "Fréquence (monobit)", lambda bits, data: frequency(bits)),
    ("block_frequency", "Fréquence par blocs (M = 128)", lambda bits, data: block_frequency(bits)),
    ("runs", "Séries (runs)", lambda bits, data: runs(bits)),
    ("longest_run", "Plus longue série de 1", lambda bits, data: longest_run(bits)),
    ("approximate_entropy", "Entropie approchée (m = 10)", lambda bits, data: approximate_entropy(bits)),
    ("cumulative_sums", "Sommes cumulées", lambda bits, data: cumulative_sums(bits)),
    ("byte_chi_square", "χ² sur les octets", lambda bits, data: byte_chi_square(data)),
]


def run_all(data: bytes):
    bits = to_bits(data)
    results = []
    for key, label, fn in TESTS:
        p = fn(bits, data)
        results.append({"key": key, "label": label, "p": p, "pass": p >= ALPHA})
    return results
