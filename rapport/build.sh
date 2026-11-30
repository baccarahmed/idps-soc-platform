#!/usr/bin/env bash
# Compilation reproductible du rapport PFE IDPS/SOC.
set -euo pipefail

cd "$(dirname "$0")"

mkdir -p build/chapters build/figures
rm -f build/main.aux build/main.bbl build/main.blg build/main.log build/main.out build/main.toc \
      build/main.lof build/main.lot build/main.pdf rapport.pdf

run_pdflatex() {
  pdflatex -interaction=nonstopmode -halt-on-error -output-directory=build main.tex >/dev/null
}

echo "[1/4] pdflatex (premiere passe)"
run_pdflatex

echo "[2/4] bibtex"
bibtex build/main >/dev/null

echo "[3/4] pdflatex (bibliographie)"
run_pdflatex

echo "[4/4] pdflatex (references croisees)"
run_pdflatex

cp build/main.pdf rapport.pdf

echo "Controle des avertissements critiques :"
if grep -E "Undefined (references|citations)|There were undefined" build/main.log; then
  echo "ERREUR : references ou citations non definies." >&2
  exit 1
fi
if grep -E "^! " build/main.log; then
  echo "ERREUR : compilation LaTeX interrompue." >&2
  exit 1
fi

echo "OK : rapport/pdf -> rapport/rapport.pdf"
