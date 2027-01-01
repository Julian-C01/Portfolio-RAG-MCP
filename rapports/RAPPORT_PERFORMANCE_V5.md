# Rapport de performance v5.0.0

- Verdict : **CAP_ATTESTE**, étapes 139/139
- Date : 2027-01-01T22:55:29+00:00
- Machine : python 3.12.16, systeme Windows, fils 12
- Sceau SHA-256 : `db371db9ea977c8c91071a39963fe841cd929ee73a8679d69ee6ebe9629a1fef`

Durées médianes, tous moteurs sur la même entrée. L'erreur du jumeau est mesurée sur une taille tenue à l'écart.

| Opération | Moteur | Taille | Durée (µs) | Erreur du jumeau |
|---|---|---:|---:|---:|
| analyse_document | rust_natif | 150 | 3 932.6 | 16.0 % |
| analyse_document | python_miroir | 150 | 35 265.7 | 7.2 % |
| rappel_memoire | rust_natif | 2000 | 95.6 | 10.6 % |
| rappel_memoire | python_miroir | 2000 | 2 479.6 | 16.5 % |
| scellement | rust_natif | 1048576 | 10 007.3 | 3.5 % |
| scellement | openssl | 1048576 | 9 488.8 | 1.4 % |
| echange_lot | rust_natif | 200000 | 505.6 | 132.7 % |
| echange_lot | python_miroir | 200000 | 506.9 | 136.8 % |
| echange_lot | json | 200000 | 25 164.5 | 4.4 % |
| routage | zero_token | 200 | 2 898.8 | 0.2 % |
| mutation_prouvee | z3 | 4 | 268 700.0 | 0.5 % |
| regle_apprise | z3 | 4 | 81 026.9 | 2.9 % |
| appel_mcp | rust_natif | 500 | 11 385.7 | 0.2 % |
