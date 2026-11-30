/**
 * Présentation déterministe de l'indicateur de menace (v1).
 *
 * Ces fonctions pures sont volontairement séparées du composant React pour
 * pouvoir tester le tri, le libellé de niveau, la tendance et le drill-down
 * sans monter Chart.js ni le DOM.
 */

export const LEVEL_STYLES = {
  faible: { tone: 'low', color: 'var(--ok)', label: 'Faible' },
  modere: { tone: 'medium', color: 'var(--warn)', label: 'Modéré' },
  eleve: { tone: 'high', color: 'var(--sev-high)', label: 'Élevé' },
  critique: { tone: 'critical', color: 'var(--critical)', label: 'Critique' },
};

export function levelStyle(level, fallbackLabel) {
  const style = LEVEL_STYLES[level] || LEVEL_STYLES.faible;
  return { ...style, label: fallbackLabel || style.label };
}

function decimal(value, digits = 1) {
  if (value === null || value === undefined || value === '') return '–';
  const number = Number(value);
  if (!Number.isFinite(number)) return '–';
  return number.toFixed(digits).replace('.', ',');
}

export function formatScore(score) {
  const text = decimal(score);
  return text === '–' ? '– / 100' : `${text} / 100`;
}

export function formatPercent(ratio) {
  const number = Number(ratio);
  if (!Number.isFinite(number)) return '–';
  return `${decimal(number * 100, 0)} %`;
}

/** Formate un pourcentage déjà exprimé sur 0–100 (taux de faux positifs). */
export function formatRate(rate) {
  const number = Number(rate);
  if (!Number.isFinite(number)) return '–';
  return `${decimal(number, 1)} %`;
}

export function formatTrend(trend) {
  const number = Number(trend);
  if (!Number.isFinite(number) || number === 0) return 'Stable';
  const sign = number > 0 ? '+' : '−';
  return `${sign}${decimal(Math.abs(number))} pts`;
}

/**
 * Barres des facteurs, triées par contribution décroissante.
 * La largeur est relative à la plus grande contribution absolue afin qu'une
 * tendance négative reste lisible sans inverser l'échelle.
 */
export function factorBars(factors = []) {
  const valid = (Array.isArray(factors) ? factors : [])
    .filter((factor) => factor && typeof factor.contribution === 'number')
    .map((factor) => ({ ...factor }))
    .sort((a, b) => b.contribution - a.contribution || a.label.localeCompare(b.label, 'fr-FR'));
  const max = Math.max(1, ...valid.map((factor) => Math.abs(factor.contribution)));
  return valid.map((factor) => ({
    ...factor,
    contributionLabel: `${factor.contribution > 0 ? '+' : factor.contribution < 0 ? '−' : ''}${decimal(Math.abs(factor.contribution))}`,
    width: Math.max(2, Math.round((Math.abs(factor.contribution) / max) * 100)),
    color: factor.contribution < 0
      ? 'var(--sev-low)'
      : factor.available === false
        ? 'var(--text-dim)'
        : LEVEL_STYLES.faible.color,
  }));
}

/** Tri stable des vecteurs : volume, puis dynamique, puis identifiant. */
export function sortVectors(vectors = []) {
  return (Array.isArray(vectors) ? vectors : [])
    .slice()
    .sort((a, b) =>
      (b.alert_count || 0) - (a.alert_count || 0)
      || (b.trend || 0) - (a.trend || 0)
      || String(a.id || '').localeCompare(String(b.id || ''), 'fr-FR'));
}

/**
 * Type exact attendu par le filtre partagé des événements.
 * Les libellés du catalogue (`dns_tunneling`) ne correspondent pas toujours à
 * la casse réelle (`DNS Tunneling`) : on réutilise la variante observée.
 */
export function vectorEventType(vector) {
  if (!vector || typeof vector !== 'object') return '';
  const rawTypes = Array.isArray(vector.raw_types) ? vector.raw_types : [];
  const canonical = String(vector.id || '').toLowerCase().replace(/[^a-z0-9]+/g, '_');
  return rawTypes.find((type) => String(type).toLowerCase().replace(/[^a-z0-9]+/g, '_') === canonical)
    || rawTypes[0]
    || vector.id
    || '';
}

export function vectorTone(severity) {
  return {
    Critical: 'critical',
    High: 'high',
    Medium: 'medium',
    Low: 'low',
    Info: 'low',
  }[severity] || 'low';
}
