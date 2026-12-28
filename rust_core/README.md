# gnj_rust_core

Noyaux natifs du Cycle III (étapes 87 à 90), en Rust, avec un pont Python (PyO3, une seule roue pour Python ≥ 3.11).

| Module | Étape | Rôle |
|---|---|---|
| `biche_simd` | 88 | k plus proches voisins, exhaustif, sur codes int8 (AVX2 détecté à l'exécution, repli portable identique) |
| `nemea_shield` | 89 | secrets, IBAN, NIR, cartes, emails et injections en une passe, sans allocation, en temps linéaire |
| `sanglier_stream` | 90 | découpage parallèle de texte, Markdown et JSON, par frontières et rupture d'entropie |

## Commandes

```sh
cargo test --release                                  # Rust pur : ni Python ni python3.dll
cargo clippy --all-targets                            # noyaux
cargo clippy --all-targets --features extension-module   # noyaux et pont
cargo run --release --example banc                    # latences ; code 1 si un budget est dépassé
maturin build --release                               # roue Python
python verifier_pont.py                               # pont, une fois la roue installée (numpy requis)
```

PyO3 est derrière la feature `extension-module`, que maturin active : les tests Rust se lancent ainsi sans Python, alors
qu'un binaire de test lié à `python3.dll` ne démarrerait pas si cette DLL est hors du `PATH`.

## Python

```python
import gnj_rust_core as gnj

index = gnj.IndexBiche(vecteurs_float32)              # tampon (n, d) contigu
index.rechercher(requete, k=10)                       # [(indice, score)]
gnj.scanner_nemea(texte)                              # [(catégorie, début, fin)]
gnj.segmenter_sanglier(texte, cible=1024)             # [(début, fin, entropie, frontière)]
```

Les noyaux lisent la mémoire des objets Python sans la copier (`adresse_tampon` le montre). Le GIL est relâché pour
`str` et `bytes`, immuables, et gardé pour les autres tampons, qu'un autre fil pourrait modifier. Pour un `str`, les
positions sont des indices de caractères ; sinon, des octets.

## Mesures

Ryzen 5 5600 (6 cœurs, AVX2, 32 Mo de cache L3), Windows 11, médianes de `examples/banc.rs` :

| Mesure | Médiane |
|---|---|
| 100 000 × 256, top 10 | 0,22 ms |
| 100 000 × 384, top 10 | 0,39 ms (95e centile : 0,51 ms) |
| 100 000 × 768, top 10 | 1,47 ms |
| Scanner, 1 Kio | 2 µs |
| Scanner, 4 Kio | 7,5 µs |
| Découpage Markdown, 64 Mio | 3,6 Gio/s |
| Découpage JSON Lines, 64 Mio | 2,4 Gio/s |

## Limites

- **Biche** lit tous les codes : au-delà du cache L3, le temps suit la bande passante mémoire. À 768 dimensions,
  100 000 vecteurs ne tiennent pas sous 0,5 ms sur cette machine. La quantification a un pas par vecteur, alors que
  `src/biche_index_subms.py` a un pas par dimension : les codes des deux index ne sont pas interchangeables.
- **Némée** ne décode rien (base64, homoglyphes, lettres espacées, « [at] ») et ignore téléphones et adresses IP :
  il précède `securite.py`, il ne le remplace pas. Les formules d'injection sont des suites de mots, en français et en
  anglais : une paraphrase passe.
- **Sanglier** : un segment par bloc de 256 Kio peut rester sous la taille minimale.
