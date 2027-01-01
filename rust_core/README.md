# gnj_rust_core

Noyaux natifs du Cycle III (étapes 87 à 91) et du Colisée économique (étape 98), en Rust, avec un pont Python (PyO3, une seule roue pour Python ≥ 3.11).

| Module | Étape | Rôle |
|---|---|---|
| `biche_simd` | 88 | k plus proches voisins, exhaustif, sur codes int8 (AVX2 détecté à l'exécution, repli portable identique) |
| `nemea_shield` | 89 | secrets, IBAN, NIR, cartes, emails et injections en une passe, sans allocation, en temps linéaire |
| `sanglier_stream` | 90 | découpage parallèle de texte, Markdown et JSON, par frontières et rupture d'entropie |
| `quant_replay` | 91 | bootstrap du Sharpe, Deflated Sharpe Ratio et Monte-Carlo du repli, reproductibles par graine |
| `colisee_economique` | 98 | vies économiques simulées en flux, 8 fils au plus, mémoire indépendante du nombre de vies |
| `arbre_decision_venture` | 105 | MCTS (UCB1) sur 90 jours, 8 fils au plus, et test A/B bayésien exact |
| `json_strict` | 107 | JSON strict et borné, sans dépendance, pour le serveur MCP |
| `claude_rust_bridge` | 109 | client de l'API Messages d'Anthropic, JSON et SSE, après bouclier et budget ; TLS de Windows |
| `audit_visuel_otel` | 110 | carte d'état en PNG base64, contrôle des PNG du poste, traces OTLP/JSON |
| `doc_hyper_parser` | 132 | structure d'un texte ou de mots d'OCR : titres, listes, champs, tableaux ; 8 fils au plus |
| `graphe_temporel_rust` | 134 | faits bitemporels, chemins temporels et rappel hiérarchique, au bit près du miroir Python |
| `crypto_post_quantique` | 135 | X-Wing, AES-256-GCM, Ed25519 et ML-DSA-65, par des crates en Rust pur |
| `bus_zerocopy_rust` | 138 | lots binaires partagés sans copie entre abonnés d'un même processus, files et mémoire bornées |
| `bin/gnj_mcp_rust` | 107 à 110 | serveur MCP natif sur stdio : Colisée, Némée, statut, bus d'événements UDP local, Claude, images et traces, sans Python |

## Commandes

```sh
cargo test --release                                  # Rust pur : ni Python ni python3.dll
cargo clippy --all-targets                            # noyaux
cargo clippy --all-targets --features extension-module   # noyaux et pont
cargo build --release --bin gnj_mcp_rust              # serveur MCP natif
cargo run --release --example banc                    # latences ; code 1 si un budget est dépassé
maturin develop --release                             # compile et installe dans le venv actif
maturin build --release                               # roue Python
python verifier_pont.py                               # pont, une fois la roue installée (numpy requis)
```

PyO3 est derrière la feature `extension-module`, que maturin active : les tests Rust se lancent ainsi sans Python, alors
qu'un binaire de test lié à `python3.dll` ne démarrerait pas si cette DLL est hors du `PATH`.

## Python

Dans le dépôt, passer par `src/noyau_rust_hybride.py` : mêmes fonctions, entrées contrôlées, et un repli Python au résultat
identique si l'extension manque. Toute modification d'un résultat ici doit être portée dans ce repli et changer la version
mineure du crate (`CONTRAT`). `python -m src.arene_python_vs_rust` compare les deux. Appel direct :

```python
import gnj_rust_core as gnj

index = gnj.IndexBiche(vecteurs_float32)              # tampon (n, d) contigu
index.rechercher(requete, k=10)                       # [(indice, score)]
gnj.scanner_nemea(texte)                              # [(catégorie, début, fin)]
gnj.segmenter_sanglier(texte, cible=1024)             # [(début, fin, entropie, frontière)]

# rendements : un par trade, en fraction du capital. Chaque appel rend un dict.
gnj.simuler_bootstrap_sharpe(rendements, 100_000, graine=91)            # p05, mediane, p95, probabilite_perte…
gnj.calculer_dsr_rapide(rendements, nb_essais=200, graine=91)           # dsr, eligible, verdict…
gnj.simuler_monte_carlo_drawdown(rendements, 10_000, 0.01, 100_000, graine=91)   # drawdown_p95, drawdown_p99…
```

Les noyaux lisent la mémoire des objets Python sans la copier (`adresse_tampon` le montre). Le GIL est relâché pour
`str` et `bytes`, immuables, et gardé pour les autres tampons, qu'un autre fil pourrait modifier. Pour un `str`, les
positions sont des indices de caractères ; sinon, des octets. Les séries de rendements, courtes, sont copiées.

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
| Bootstrap du Sharpe, 100 000 tirages de 250 trades | 3,9 ms |
| Monte-Carlo du repli, 100 000 trajectoires de 250 trades | 4,7 ms |
| Deflated Sharpe Ratio, 250 trades | 0,8 ms |

## Limites

- **Biche** lit tous les codes : au-delà du cache L3, le temps suit la bande passante mémoire. À 768 dimensions,
  100 000 vecteurs ne tiennent pas sous 0,5 ms sur cette machine. La quantification a un pas par vecteur, alors que
  `src/biche_index_subms.py` a un pas par dimension : les codes des deux index ne sont pas interchangeables.
- **Némée** ne décode rien (base64, homoglyphes, lettres espacées, « [at] ») et ignore téléphones et adresses IP :
  il précède `securite.py`, il ne le remplace pas. Les formules d'injection sont des suites de mots, en français et en
  anglais : une paraphrase passe.
- **Sanglier** : un segment par bloc de 256 Kio peut rester sous la taille minimale.
- **Rejeu quantitatif** :
  - les trades sont tirés indépendamment : des pertes qui se suivent dans la réalité donnent un repli sous-estimé ;
  - `p05` et `p95` encadrent 90 % des tirages ; l'intervalle bilatéral à 95 % est `p025` à `p975` ;
  - le coupe-circuit de −2,5 % se mesure depuis le plus haut de toute la trajectoire. Sans dates, la version
    journalière n'est pas calculable ; la probabilité rendue la majore, et tend vers 1 sur une longue série ;
  - le DSR ne connaît que le nombre d'essais, pas leurs Sharpe : il leur prête la dispersion d'une stratégie sans
    avantage. `synthese_neuro_symbolique.sharpe_deflate`, qui reçoit ces Sharpe, peut donner une autre valeur ;
  - près de 0,95, l'estimation de cette dispersion peut déplacer le DSR de quelques millièmes selon la graine.
