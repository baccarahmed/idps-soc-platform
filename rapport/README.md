# Sources LaTeX du rapport PFE

## Contenu

- `main.tex` : fichier racine, préambule validé et page de garde TEK-UP.
- `chapters/` : pages liminaires, introduction, chapitres 1 à 7 et annexes A à F.
- `figures/gantt.tex` : planning reconstitué sur 12 semaines (`pgfgantt`).
- `bibliographie.bib` : références au format du rapport de référence (section « Webography »).
- `build.sh` : compilation `pdflatex → bibtex → pdflatex → pdflatex`.
- `check.sh` : contrôle final (compilation, références, placeholders, secrets, adresses IP).
- `rapport.pdf` : PDF généré (artifact final).

## Compilation

```bash
cd /home/baccar/Bureau/idps_project/rapport
./build.sh
```

Le PDF est copié dans `rapport/rapport.pdf`. Les fichiers auxiliaires sont confinés dans `rapport/build/`.

## Contrôle qualité

```bash
./check.sh
```

Le contrôle vérifie notamment l'absence de références/citations non définies, de placeholders, de secrets et d'adresses IP hors RFC 5737.

## Chaîne d'outils

`pdflatex`, `bibtex`, `pgfgantt`, `pgfplots` et `cleveref` sont disponibles dans l'environnement. `latexmk`, `biber`, `xelatex` et `siunitx` ne sont pas utilisés.
