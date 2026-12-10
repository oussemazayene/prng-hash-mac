# Génération de nombres pseudo-aléatoires par fonctions de hachage et MAC

Projet de module · ENISo 2026/2027 · Oussema Zayene & Oussema Dimassi

Implémentation, à partir de zéro, des générateurs pseudo-aléatoires cryptographiques fondés sur
les fonctions de hachage et sur HMAC, avec une interface web pour les observer, les tester et les attaquer.
Aucune dépendance : Python 3.8+ et sa bibliothèque standard suffisent.

## Lancer l'application
Ouvrez un terminal **dans ce dossier**, puis :
```
py app.py
```
Le navigateur s'ouvre sur `http://127.0.0.1:8765`. Pour l'arrêter, appuyez sur **Ctrl + C** dans le terminal.
Sous Linux ou macOS, remplacez `py` par `python3`.

## Lancer les tests
```
py -m unittest -v
```
Il y a 22 tests. L'un d'eux vérifie les 10 084 vecteurs officiels du NIST.

## Ce que contient l'interface
| Onglet | Contenu |
|---|---|
| 01 Générer | Bitmap de 65 536 bits, histogramme, entropie ; « mur de bruit » qui compare les 9 générateurs |
| 02 Sous le capot | État interne (K, V) ou (V, C) d'un HMAC_DRBG ou Hash_DRBG, opération par opération |
| 03 Tester | 7 tests de NIST SP 800-22 sur plusieurs séquences de 100 000 bits, avec le seuil de proportion du NIST |
| 04 Attaquer | Prédiction du Mersenne Twister à partir de 624 sorties ; vol de l'état d'un HMAC_DRBG |
| 05 Conformité | 10 084 vecteurs NIST CAVP, valeurs de référence des RFC, performances |

## Organisation du code
```
prng/
  hmac_impl.py   HMAC écrit à la main (RFC 2104) au-dessus de SHA-256
  drbg.py        Hash_DRBG et HMAC_DRBG (NIST SP 800-90A Rev. 1) : instantiate, generate, reseed
  kdf.py         hachage et HMAC en mode compteur, PRF de TLS 1.2, HKDF (RFC 5869)
  weak.py        contre-exemples : LCG rand() du C, Mersenne Twister et son attaque par clonage
  stats.py       7 tests statistiques de NIST SP 800-22
  vectors.py     vérification contre les vecteurs officiels du NIST
  generators.py  catalogue des 9 générateurs comparés
app.py           serveur web local (http.server)
static/          interface : index.html, style.css, app.js
tests/           tests unitaires et vecteurs NIST (compressés)
```

## Validation
* **HMAC** : RFC 4231 (cas 1 et 2), et identique au module `hmac` de Python.
* **Hash_DRBG et HMAC_DRBG** : 10 084 / 10 084 vecteurs NIST CAVP (SHA-1 à SHA-512/256,
  avec et sans résistance à la prédiction). Les vecteurs proviennent du fichier
  `evprand.txt` des tests d'OpenSSL.
* **HKDF** : RFC 5869, cas de test 1. **PRF de TLS 1.2** : identique à `openssl kdf TLS1-PRF`.
* **Tests statistiques** : on retrouve les p-valeurs des exemples de NIST SP 800-22.

## Limites
Ce code sert à apprendre. L'arithmétique de Python n'est pas à temps constant, et les secrets
restent en mémoire. Pour protéger de vraies données, utilisez `secrets` / `os.urandom`,
qui s'appuient sur le générateur du système d'exploitation.

## Références
* NIST SP 800-90A Rev. 1, *Recommendation for Random Number Generation Using Deterministic RBGs*, 2015.
* NIST SP 800-22 Rev. 1a, *A Statistical Test Suite for Random and Pseudorandom Number Generators*, 2010.
* W. Stallings, *Cryptography and Network Security*, chapitre « Pseudorandom number generation using hash functions and MACs ».
* RFC 2104 (HMAC), RFC 4231 (vecteurs HMAC-SHA-2), RFC 5869 (HKDF), RFC 5246 (TLS 1.2).
* M. Matsumoto, T. Nishimura, « Mersenne Twister », ACM TOMACS, 1998.
