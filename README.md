# ASCON-128 en C et ASCON-Short : chiffrement léger authentifié pour IoT contraint

Projet de fin d'études (Ingénieur Cybersécurité, 2025). Le dépôt contient deux choses distinctes :

| Fichier | Ce que c'est | Statut |
|---|---|---|
| `AsconOriginal.c/.h` | Implémentation d'**Ascon-128** (spécification v1.2, 12/6/12 tours, clé et nonce de 128 bits) | **Conforme**, vérifiée (voir ci-dessous) |
| `AsconShort.c/.h` et le reste | **ASCON-Short** : variante expérimentale à tours réduits, avec masquage, anti-rejeu et rekeying, sur un transport inspiré de CoAP | **Prototype expérimental, non conforme à ASCON, non analysé** |

## Conformité d'`AsconOriginal.c`

- Il retrouve le KAT officiel de la soumission Ascon-128 à NIST LWC (Count = 1 : clé = nonce = `000102…0f`, AD et message vides, tag `E355159F292911F794CB1432A0103A8A`).
- Il est comparé à une implémentation de référence indépendante, écrite directement d'après la spécification (`tests/ascon_ref.py`), sur **625 combinaisons** de longueurs d'AD et de message (0 à 24 octets), y compris tous les cas limites de bourrage. Aucune différence.
- Le déchiffrement redonne le message et refuse un tag modifié sur ces 625 cas.
- Les vecteurs 1 à 4 de `run_tests()` viennent de cette référence, pas du fichier officiel complet. Pour une vérification plus large, on peut rejouer le fichier KAT officiel de la soumission (`LWC_AEAD_KAT_128_128.txt`) : ce n'est pas encore fait.

Ce n'est **pas** l'Ascon-AEAD128 de NIST SP 800-232 : cet algorithme a un autre IV, un débit de 128 bits et d'autres conventions d'octets.

```bash
make test        # vecteurs de test, comparaison avec la référence Python, KAT officiel
```

Une correction notable, faite après relecture : une version antérieure de ce dépôt utilisait des constantes de tour qui n'étaient pas celles d'ASCON et n'ajoutait pas le bloc de bourrage quand la longueur du message ou des données associées est un multiple de 8 octets. Les sorties n'étaient donc pas celles d'Ascon-128, et les « vecteurs de test » de l'époque étaient générés par le même code. Ils ont été remplacés.

## ASCON-Short (expérimental)

Variante qui explore le compromis latence / marge de sécurité en réduisant le nombre de tours :

- `standard` (12/6/12), `balanced` (10/5/10), `ultra-short` (8/4/8) ;
- **anti-rejeu** par compteur de messages intégré au tag ;
- **rekeying** automatique après un nombre configurable de blocs ;
- **démonstration de masquage** (partage de clé en deux parts) ;
- transport UDP sur le port 5683, inspiré de CoAP.

**ASCON-Short n'est pas compatible avec Ascon-128**, même en mode `standard`. Différences connues avec la spécification : IV différent, constantes de tour différentes de celles d'`AsconOriginal.c`, permutation supplémentaire après les données associées, tours supplémentaires pour le premier bloc, compteur de rejeu mêlé au tag. Le mode masqué change aussi le chiffré obtenu (le masquage n'est pas transparent). Aucune analyse de sécurité n'a été faite sur ces variantes : les tours réduits sont une exploration, pas une recommandation.

### Mesures

Latence mesurée de moins de 0,15 ms par message, pour une empreinte mémoire d'environ 8,2 Ko (mesures du projet initial, non rejouées pour cette version du dépôt).

Test d'avalanche sur ASCON-Short (`make test_avalanche`, message de 64 octets, 256 essais, 512 bits de sortie), mesuré sur les trois variantes :

| Entrée modifiée | Bits du résultat qui changent en moyenne |
|---|---|
| un bit du message | environ 34 % (172 à 175 sur 512) |
| un bit de la clé | environ 62 % (319 à 320 sur 512) |

Les trois variantes donnent à peu près les mêmes pourcentages. Ce test seul ne permet donc pas de les distinguer ni de conclure sur la sécurité des tours réduits. La diffusion plus faible côté message s'explique par la construction éponge : un bit modifié ne se propage qu'à partir de son bloc, pas vers les blocs précédents.

## Limites connues

- Le masquage utilise une valeur dérivée de la clé et du nonce (`mask_generator`) et non un aléa frais : il montre le mécanisme, mais **ne protège pas contre une attaque DPA/SPA**.
- `diversify_key` est un stub : le commentaire parle d'un HMAC-SHA256 tronqué, mais le code fait une simple copie.
- L'intégration « CoAP » ne parse pas les options CoAP et n'est pas conforme à la RFC 7252.
- Clés et nonces de démonstration codés en dur dans les exemples client/serveur.
- Aucune garantie de temps constant au-delà de la comparaison du tag dans `ascon_decrypt`.

## Structure du dépôt

```
AsconOriginal.c/.h     Ascon-128 de référence + vecteurs de test
AsconShort.c/.h        Variante expérimentale : tours réduits, masquage, rekeying, anti-rejeu
AsconSelector.c/.h     Choix de variante selon la longueur du message
client_coap_ascon.c    Client de démonstration (transport inspiré CoAP)
server_coap_ascon.c    Serveur de démonstration
AntiReplayClient.c     Démonstration du mécanisme anti-rejeu (client)
AntiReplayServer.c     Démonstration du mécanisme anti-rejeu (serveur)
ascon_avalanche_test.c Test d'effet avalanche
debug_mask.c, debug_perm.c, demo_rekey.c   Outils de debug et démonstrations
hex_utils.c/.h         Conversions hexadécimales
tests/ascon_ref.py     Référence Ascon-128 écrite d'après la spécification
tests/test_cross.c     Génère les sorties C comparées à la référence
Makefile               Cibles : all, test, clean
```

## Compilation

```bash
make               # compile tout (gcc, C99)
make test          # conformité d'Ascon-128
./test_ascon       # tests aller-retour d'ASCON-Short
./test_avalanche   # effet avalanche
./server_coap_ascon &
./client_coap_ascon
```

Testé sous Linux (gcc). Un portage ARM a été fait sous QEMU lors du projet initial.

## Licence

Usage académique et démonstratif. À ne pas utiliser en production sans audit cryptographique indépendant.
