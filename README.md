# ASCON-Short — Chiffrement léger authentifié pour IoT contraint

Prototype de recherche réalisé dans le cadre d'un projet de fin d'études (Ingénieur Cybersécurité, 2025). Implémentation en C d'une variante à rounds réduits d'ASCON-128 (AEAD, finaliste puis standard NIST de cryptographie légère), avec intégration sur un transport inspiré de CoAP, pensée pour des objets connectés à ressources limitées (ARM, embarqué).

## Ce que fait ce projet

- **Chiffrement authentifié (AEAD)** basé sur la permutation ASCON, avec 3 variantes de rounds :
  - `standard` (12/6/12 rounds) — conforme aux paramètres officiels ASCON-128
  - `balanced` (10/5/10 rounds) — compromis sécurité/performance
  - `ultra-short` (8/4/8 rounds) — orienté très faible latence, au prix d'une marge de sécurité réduite
- **Anti-rejeu** par cache de nonces et compteur de messages intégré au tag
- **Rekeying automatique** après un nombre configurable de blocs chiffrés
- **Démonstration de masquage** (contre-mesure de principe face aux attaques par canaux auxiliaires — voir limites ci-dessous)
- **Transport inspiré de CoAP** : client/serveur UDP sur le port 5683
- **Suite de tests empiriques** : effet avalanche (diffusion/confusion) sur 256 essais par variante, mesuré par distance de Hamming

## Résultats mesurés

| Variante | Latence/message | Empreinte mémoire |
|---|---|---|
| standard/balanced/ultra-short | < 0,15 ms | 8,2 Ko |

Tests d'avalanche (message de 64 octets, 256 essais) :
- Flip d'un bit du message : ~37 % des bits du ciphertext changent en moyenne
- Flip d'un bit de la clé : ~62 % des bits du ciphertext changent en moyenne

*(La diffusion inférieure à 50 % sur le flip de message s'explique par la structure de type flux/éponge : un bit modifié ne se propage qu'à partir de son bloc, pas rétroactivement sur les blocs précédents — comportement attendu de ce type de construction, pas une anomalie.)*

## Limites connues (assumées volontairement)

Ce projet est un prototype pédagogique et de recherche, pas une bibliothèque de production. Points à ne pas survendre :

- **Le masquage utilise une valeur constante** (`0xA5 + i`) plutôt qu'un aléa généré à chaque exécution. Cela démontre le *mécanisme* du masquage par partage de clé en deux parts, mais **ne constitue pas une protection réelle contre une attaque DPA/SPA**, qui nécessite un aléa frais à chaque exécution.
- **`diversify_key` est un stub** : le commentaire mentionne du HMAC-SHA256 tronqué, mais l'implémentation actuelle fait une simple copie. Non finalisé.
- **L'intégration "CoAP" est simplifiée** : transport UDP sur le port standard CoAP (5683) avec un octet marqueur de payload, mais sans parsing des options CoAP ni conformité complète à la RFC 7252.
- Clés et nonces de démonstration codés en dur dans les exemples client/serveur (à ne jamais faire en production).

## Structure du dépôt

```
AsconOriginal.c/.h     Implémentation ASCON-128 de référence (12/6/12 rounds, conforme au standard)
AsconShort.c/.h        Variante à rounds réduits + masquage + rekeying + anti-rejeu
AsconSelector.c/.h     Sélection dynamique de variante selon la longueur du message
client_coap_ascon.c    Client de démonstration (transport inspiré CoAP)
server_coap_ascon.c    Serveur de démonstration
AntiReplayClient.c/.h  Démonstration du mécanisme anti-rejeu (client)
AntiReplayServer.c     Démonstration du mécanisme anti-rejeu (serveur)
ascon_avalanche_test.c Suite de tests de diffusion/confusion (effet avalanche)
debug_mask.c           Outil de debug pour visualiser l'effet du masquage
debug_perm.c           Outil de debug pour visualiser la permutation round par round
demo_rekey.c           Démonstration du rekeying automatique
hex_utils.c/.h         Utilitaires de conversion hexadécimale
Makefile               Compilation des cibles principales
```

## Compilation

```bash
# Tests unitaires intégrés (vecteurs de test, 4 variantes)
gcc -O2 -Wall -DASCON_SHORT_MAIN -o test_ascon AsconShort.c hex_utils.c -lm
./test_ascon

# Test d'effet avalanche
gcc -O2 -Wall -o test_avalanche ascon_avalanche_test.c AsconShort.c hex_utils.c -lm
./test_avalanche

# Client/serveur de démonstration
make server_coap_ascon client_coap_ascon
./server_coap_ascon &
./client_coap_ascon
```

Testé sous Linux (gcc, -std=c99). Portage ARM réalisé via émulation QEMU dans le cadre du projet initial.

## Contexte

Projet réalisé en autonomie dans le cadre d'un projet de fin d'études en cybersécurité (2025), portant sur la sécurisation des communications pour objets connectés à ressources contraintes.

## Licence

Usage académique et démonstratif. Ne pas utiliser tel quel en production sans audit cryptographique indépendant.
