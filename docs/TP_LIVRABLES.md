# Livrables TP1 / TP2 — définition et production

Ce document décrit les quatre livrables attendus pour la soutenance, leur
contenu, leur mode de production et les critères d'acceptation. Les fichiers
sont générés de façon reproductible par `scripts/export_tp_deliverables.py`
dans `deliverables/tp/`.

## 1. Vue d'ensemble

| Livrable | Fichier | Question à laquelle il répond |
|---|---|---|
| **L1 — Synthèse** | `L1_synthese.md` | La plateforme couvre-t-elle les TP, et à quel titre ? |
| **L2 — NIDS / SIEM** | `L2_nids.json` | Quelles détections réseau et quels volumes le SIEM a-t-il traités ? |
| **L3 — HIDS** | `L3_hids.json` | Quels événements hôte (auth.log, FIM, webshells) sont remontés ? |
| **L4 — Corrélation et réponse** | `L4_correlation.json` | Les deux capteurs sont-ils corrélés, et quelles règles/playbooks répondent ? |

Deux fichiers complètent l'ensemble :

| Fichier | Rôle |
|---|---|
| `LIVRABLES.md` | Index lisible avec les compteurs clés (règles, playbooks, alertes hybrides) |
| `manifest.json` | Traçabilité : horodatage, API, fenêtre, statut HTTP de chaque endpoint |

## 2. Contenu détaillé

### L1 — Synthèse de conformité

- rappel du périmètre et de la fenêtre d'analyse ;
- tableau des contrôles automatiques (santé API, règles, playbooks, agrégats
  HIDS, corrélation hybride, présence des documents et scripts) ;
- statut ✅ / ⚠️ / ❌ pour chaque contrôle ;
- renvoi vers `docs/TP_MATRICE_CONFORMITE.md` et `docs/TP_DEROGATION.md`.

Un ⚠️ signale une donnée absente mais non bloquante (par exemple un agrégat
vide avant de lancer le scénario). Le mode `--strict-data` transforme ces
avertissements en échecs.

### L2 — Preuves NIDS / SIEM

- `/stats/overview` : volumes d'événements, alertes, incidents, blocages ;
- `/stats/attacks-over-time?hours=N` : répartition temporelle ;
- `/stats/top-source-ips` : principales sources ;
- `/alerts?limit=200` : dernières alertes avec règle, sévérité et IP.

Chaque endpoint est conservé avec son **statut HTTP** et sa charge utile (ou
son message d'erreur) : un livrable ne masque jamais une collecte échouée.

### L3 — Preuves HIDS

- `/stats/hids/overview?hours=N` : total, catégories (`auth_failures`,
  `accounts_created`, `sudoers_changes`, `webshells`, `file_changes`,
  `apache_errors`) et hôtes concernés ;
- `/stats/soc/unified?hours=N` : volumes NIDS/HIDS et résumé hybride.

Le rapport SCA reste un artefact séparé, produit par
`python scripts/sca_check.py --format json --output deliverables/tp/sca.json`
(ou `--format markdown`).

### L4 — Corrélation et réponse

- résumé des alertes hybrides (`hybrid.alerts`, IP sources) ;
- `/alerts?rule_id=hybrid_nids_hids` : détail des alertes de la règle ;
- règles Option B chargées (identifiants, sévérité, MITRE, playbook) ;
- playbooks Option B chargés (déclencheur, approbation requise, étapes).

L'objectif est de démontrer que la chaîne
`port_scan → ssh_auth_failure → ssh_auth_success` produit bien une alerte
`hybrid_nids_hids` (Critical, `T1046/T1110/T1078`) traitée par
`block_hybrid_chain`.

## 3. Production

### 3.1 Prérequis

- pile SOC démarrée (API, TimescaleDB, Redis) ;
- clé API de rôle lecture (`SOC_API_KEY`) ;
- scénario de laboratoire exécuté au préalable pour disposer de données.

### 3.2 Commandes

```bash
export SOC_URL=http://localhost:8001
export SOC_API_KEY="$(grep '^SOC_API_KEY=' .env | cut -d= -f2)"

# 1. Générer les détections (laboratoire isolé uniquement)
python scripts/scenario_attaque_vm.py \
  --target 192.168.1.21 --phase all \
  --source-ip 192.168.1.77 --soc-url "$SOC_URL" \
  --confirm-lab --apply

# 2. Valider la conformité
python scripts/tp_validation.py \
  --soc-url "$SOC_URL" --api-key "$SOC_API_KEY" --hours 24 --strict-data

# 3. Produire les livrables
python scripts/export_tp_deliverables.py \
  --soc-url "$SOC_URL" --api-key "$SOC_API_KEY" --hours 24
```

Sortie type :

```text
Livrables TP écrits dans deliverables/tp — règles 7, playbooks 7, hybrides 1, endpoints en échec 0
```

### 3.3 Choix de la fenêtre

`--hours` accepte `1..720`. Les valeurs proposées dans l'interface
(`24`, `72`, `168`, `720`) correspondent aux périodes 24 h, 72 h, 7 j et 30 j.
Une valeur hors catalogue retombe sur 24 h côté interface ; le script, lui,
borne la valeur et la transmet telle quelle à l'API.

## 4. Critères d'acceptation

Un livrable est accepté si :

1. `manifest.json` indique `endpoints_failed: 0` ;
2. `L1_synthese.md` ne contient aucun ❌ ;
3. `L4_correlation.json` contient au moins une alerte `hybrid_nids_hids` et
   les sept règles/playbooks Option B ;
4. `L2_nids.json` et `L3_hids.json` contiennent des volumes non nuls ;
5. les fichiers sont régénérables à l'identique (hors horodatage) à partir de
   la même base.

En cas d'écart, `scripts/tp_validation.py` donne le contrôle en échec et le
détail (règle manquante, endpoint indisponible, livrable absent).

## 5. Conservation et éthique

- Les livrables contiennent des adresses IP et des horodatages de laboratoire ;
  ils ne doivent pas être publiés sans anonymisation.
- Les scénarios ne s'exécutent que sur une infrastructure maîtrisée, avec
  `--confirm-lab`, cible RFC1918 et, pour les phases web, un port explicitement
  autorisé.
- Les phases `webshell` et `persist` n'exécutent aucune commande sur la cible :
  elles injectent des événements normalisés équivalents.
- Le journal du scénario (`/tmp/opencode/scenario_attaque_<date>.json`) sert de
  preuve d'exécution et doit être conservé avec les livrables.
