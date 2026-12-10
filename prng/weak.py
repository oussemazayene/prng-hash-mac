"""
Contre-exemples : des générateurs NON cryptographiques.

    LCG            : générateur congruentiel linéaire de rand() (C ANSI)
                     x(n+1) = (1103515245·x(n) + 12345) mod 2^31
                     ses bits de poids faible ont une période minuscule (le bit 0 alterne !)
    MersenneTwister: MT19937, le générateur du module `random` de Python.
                     Statistiquement excellent… mais 624 sorties suffisent pour
                     reconstruire tout son état et prédire toutes les suivantes.
"""

MASK32 = 0xFFFFFFFF


class LCG:
    name = "LCG (rand() du C)"

    def __init__(self, seed: int = 1):
        self.x = seed & 0x7FFFFFFF

    def next(self):
        self.x = (1103515245 * self.x + 12345) & 0x7FFFFFFF
        return self.x

    def generate(self, n_bytes, low_byte=True):
        # beaucoup de programmes font « rand() % 256 » : on garde l'octet de poids faible
        return bytes((self.next() if low_byte else self.next() >> 23) & 0xFF for _ in range(n_bytes))


# ---------------------------------------------------------------------------
# Mersenne Twister MT19937 (écrit ici pour montrer son fonctionnement)
# ---------------------------------------------------------------------------

def temper(y):
    y ^= y >> 11
    y ^= (y << 7) & 0x9D2C5680
    y ^= (y << 15) & 0xEFC60000
    y ^= y >> 18
    return y & MASK32


def _undo_right(y, shift):
    x = y
    for _ in range(32 // shift + 1):
        x = y ^ (x >> shift)
    return x & MASK32


def _undo_left(y, shift, mask):
    x = y
    for _ in range(32 // shift + 1):
        x = y ^ ((x << shift) & mask)
    return x & MASK32


def untemper(y):
    """Inverse exact de temper() : le « brouillage » de sortie est réversible."""
    y = _undo_right(y, 18)
    y = _undo_left(y, 15, 0xEFC60000)
    y = _undo_left(y, 7, 0x9D2C5680)
    y = _undo_right(y, 11)
    return y


class MT19937:
    name = "Mersenne Twister (random de Python)"

    def __init__(self, state=None, index=624):
        self.mt = list(state) if state is not None else [0] * 624
        self.index = index

    def _twist(self):
        mt = self.mt
        for i in range(624):
            y = (mt[i] & 0x80000000) | (mt[(i + 1) % 624] & 0x7FFFFFFF)
            v = mt[(i + 397) % 624] ^ (y >> 1)
            if y & 1:
                v ^= 0x9908B0DF
            mt[i] = v
        self.index = 0

    def next32(self):
        if self.index >= 624:
            self._twist()
        y = self.mt[self.index]
        self.index += 1
        return temper(y)


def clone_from_outputs(outputs):
    """
    Attaque : 624 sorties 32 bits consécutives -> état interne complet.
    Chaque sortie est temper(mt[i]) ; on inverse temper() et on obtient mt[i].
    """
    if len(outputs) < 624:
        raise ValueError("il faut 624 sorties de 32 bits")
    state = [untemper(o) for o in outputs[:624]]
    return MT19937(state, index=624)
