# Rapport de performance v5.0.0

- Verdict : **CAP_ATTESTE**, étapes 144/144
- Date : 2027-01-02T01:16:44+00:00
- Machine : python 3.12.16, systeme Windows, fils 12
- Sceau SHA-256 : `18a14f399b423db11401351d9e703f757e3ce39d19128a89e81de72b4ca868b8`

Durées médianes, tous moteurs sur la même entrée. L'erreur du jumeau est mesurée sur une taille tenue à l'écart.

| Opération | Moteur | Taille | Durée (µs) | Erreur du jumeau |
|---|---|---:|---:|---:|
| analyse_document | rust_natif | 150 | 4 088.8 | 8.0 % |
| analyse_document | python_miroir | 150 | 36 915.8 | 1.1 % |
| rappel_memoire | rust_natif | 2000 | 92.3 | 9.8 % |
| rappel_memoire | python_miroir | 2000 | 2 266.8 | 10.8 % |
| scellement | rust_natif | 1048576 | 9 851.3 | 4.4 % |
| scellement | openssl | 1048576 | 9 044.8 | 3.2 % |
| echange_lot | rust_natif | 200000 | 315.6 | 74.8 % |
| echange_lot | python_miroir | 200000 | 431.1 | 114.9 % |
| echange_lot | json | 200000 | 24 285.4 | 3.2 % |
| routage | zero_token | 200 | 2 898.3 | 1.0 % |
| mutation_prouvee | z3 | 4 | 268 904.9 | 0.2 % |
| regle_apprise | z3 | 4 | 72 187.6 | 2.5 % |
| appel_mcp | rust_natif | 500 | 16 947.3 | 3.9 % |
