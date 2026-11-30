# IDPS SOC — Design System MASTER.md

## Produit
Plateforme SOC / IDPS pour analystes de cybersécurité. Interface en français.

## Contexte
- **Product type** : Tool (scanner, détection intrusion, monitoring temps réel)
- **Target audience** : Analystes SOC Niveau 1-2, contexte de travail (triage rapide, densité d'information)
- **Style keywords** : futuriste, sombre, cyberpunk, HUD, néon, tech-noir, immersive, content-first
- **Stack** : React 18 + Vite, Chart.js via react-chartjs-2, lucide-react, CSS custom properties
- **Platform** : Web (desktop-first, tablette secondaire)

> **Source de vérité** : `frontend/src/index.css`. Ce document est une référence de design : en cas de divergence (tokens, couleurs, typographie), la valeur définie dans le CSS prévaut, ainsi que les règles de `AGENTS.md`. Toute modification de token s'applique d'abord dans `index.css`, puis est reportée ici.

---

## 1. Design System — Cyberpunk OLED

### Couleurs (Tokens)
| Token | Valeur | Usage |
|-------|--------|-------|
| `--bg` | `#080a0f` | Fond principal (quasi-noir, jamais `#000` pur) |
| `--bg-surface` | `#0a0e27` | Surfaces de carte |
| `--bg-card` | `#0c130e` | Cartes avec effet verre |
| `--bg-hover` | `#141a26` | Hover |
| `--border` | `#1f1f1f` | Bordures subtiles |
| `--border-focus` | `#00ff41` | Focus / accent actif |
| `--text` | `#e0e0e0` | Texte principal |
| `--text-muted` | `#94a3b8` | Texte secondaire |
| `--text-dim` | `#64748b` | Texte désactivé / détails |
| `--accent` | `#00ff41` | Néon vert primaire |
| `--accent-hover` | `#00cc33` | Hover accent |
| `--ok` | `#22c55e` | Succès / OK |
| `--warn` | `#f59e0b` | Avertissement |
| `--critical` | `#ef4444` | Critique / Alerte |
| `--info` | `#38bdf8` | Information |
| `--sev-critical-glow` | `rgba(239, 68, 68, 0.35)` | Glow critical |
| `--accent-glow` | `rgba(0, 255, 65, 0.4)` | Glow accent néon |

### Typographie
| Usage | Police | Taille | Graisse | Espacement |
|-------|--------|--------|---------|------------|
| UI Principal | system-ui / -apple-system / Segoe UI / Roboto | 14px | 400-700 | 0 |
| Monospace (IP, logs, hashes) | JetBrains Mono / ui-monospace | 12px | 400-700 | 0 |
| Headings | system-ui (tracking serré) | 20px-28px | 700 | -0.02em |
| Display (KPI) | JetBrains Mono / ui-monospace | 28px-40px | 700 | -0.02em |

### Espacement (4/8px base)
| Token | Valeur |
|-------|--------|
| `--space-1` | 4px |
| `--space-2` | 8px |
| `--space-3` | 12px |
| `--space-4` | 16px |
| `--space-5` | 20px |
| `--space-6` | 24px |

### Rayons & Ombres
| Token | Valeur |
|-------|--------|
| `--radius` | 10px |
| `--radius-sm` | 6px |
| `--radius-lg` | 16px |
| `--shadow` | 0 1px 3px rgba(0,0,0,0.4), 0 4px 12px rgba(0,0,0,0.2) |
| `--shadow-glow-critical` | 0 0 12px rgba(239, 68, 68, 0.15) |
| `--shadow-glow-accent` | 0 0 12px rgba(0, 255, 65, 0.15) |

### Transitions
| Token | Valeur |
|-------|--------|
| `--transition` | 150ms ease-out |
| `--transition-slow` | 300ms ease-out |
| `--animation-fast` | 80ms |
| `--animation-standard` | 150ms |
| `--animation-slow` | 300ms |

---

## 2. Composants & États

### États requis pour chaque composant
- [ ] **Loading** : Skeleton loader (pulse gradient)
- [ ] **Empty** : État vide avec message explicite + icône
- [ ] **Error** : Bannière d'erreur couleur critical, texte descriptif, bouton retry
- [ ] **Freshness** : Badge "à l'instant / il y a X min"

### Severité (couleurs cohérentes partout)
| Severité | Couleur | Usage |
|----------|---------|-------|
| Critical | `#ef4444` | Alertes critiques, bloquages |
| High | `#f97316` | Alertes élevées |
| Medium | `#f59e0b` | Alertes moyennes |
| Low | `#3b82f6` | Alertes faibles |
| Info | `#38bdf8` | Information |

### Thèmes : Dark uniquement (OLED optimisé)
- Light mode : non recommandé (perte d'impact néon)
- Contrast AA minimum 4.5:1 pour texte normal
- Glow néon utilisé avec parcimonie (text-shadow 0 0 10px max)

---

## 3. Charts (Chart.js via react-chartjs-2)

| Type de donnée | Graphique recommandé | Couleurs | Notes |
|---------------|---------------------|----------|-------|
| Événements par heure | Line Chart | `#3b82f6` | Animation 0ms au load |
| Alertes par sévérité | Doughnut | Sévérité cohérente | Donut 70% |
| Top attaquants | Bar Chart horizontale | `#3b82f6` | Valeurs tabulaires |
| Verdicts TI | Doughnut | Verdict cohérent | malicious=red, suspicious=amber, clean=green |
| Top ports | Bar Chart horizontale | `#3b82f6` | - |

**Règles Chart.js :**
- Animation duration = 0 au chargement
- Pas de remplissage par hue seule : utiliser styles de ligne + labels directs
- Tooltips clavier : focus révèle les valeurs
- Respecter `prefers-reduced-motion`

---

## 4. Accessibilité (Checklist pré-livraison)

- [ ] Aucun emoji comme icône (utiliser SVG/lucide-react)
- [ ] `cursor-pointer` sur tous les éléments cliquables
- [ ] États hover avec transitions 150-300ms
- [ ] Focus states visibles (anneau 2px `--border-focus` + anneau 4px rgba)
- [ ] Contrast texte normal ≥ 4.5:1 en mode sombre
- [ ] `prefers-reduced-motion` respecté (animations désactivées)
- [ ] Responsive : 375px, 768px, 1024px, 1440px
- [ ] Touch targets ≥ 44x44pt
- [ ] Labels ARIA sur tous les graphiques
- [ ] Role=alert pour les messages d'erreur critiques
- [ ] Pas de couleur seule pour indiquer un état (ajouter forme/texte/icône)

---

## 5. Anti-patterns à éviter

- [ ] Light mode (perte d'impact néon)
- [ ] Emojis comme icônes structurelles
- [ ] Couleur seule pour indiquer sévérité/statut
- [ ] Animations distractives sur lecture de données
- [ ] Magic numbers (utiliser les tokens CSS)
- [ ] Secrets en dur dans le frontend

---

## 6. Pages & Vues

| Vue | Composant | But principal |
|-----|-----------|---------------|
| Vue d'ensemble | Traffic | KPIs, graphiques, enrichment TI |
| Capteurs | Sensors | État des capteurs, segments |
| Règles | Rules | Éditeur YAML, corrélation |
| Événements | Events | Tableau, filtres, recherche, export CSV |
| Indicateurs SOC | SOCIndicators | MTTD, MTTR, faux positifs, MITRE |
| Topologie réseau | NetworkTopology | Flux source→dest, Est-Ouest/Nord-Sud, score risque |

---
*Généré par ui-ux-pro-max — Design System v1.0*
