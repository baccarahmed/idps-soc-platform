/**
 * Utilitaires partagés pour l'affichage du résultat d'entraînement IA.
 *
 * Le backend expose GET /ml/status sous la forme :
 *   { status, progress, message, accuracy, precision, recall, f1,
 *     n_samples, n_normal, n_attack, dataset_format, duration_seconds,
 *     rating, report: {...}, model_type, started_at, completed_at }
 *
 * Centraliser le formatage évite que la carte « Indicateurs SOC » et le
 * tableau « Flux d'événements simulés récents » divergent.
 */

export const ML_TRAINING_LABELS = {
  idle: 'EN ATTENTE',
  running: 'ENTRAÎNEMENT EN COURS',
  completed: 'TERMINÉ',
  error: 'ERREUR',
};

export const ML_TRAINING_DECISION_LABELS = {
  idle: 'en attente',
  running: 'en cours',
  completed: 'terminé',
  error: 'erreur',
};

export function mlTrainingLabel(status) {
  return ML_TRAINING_LABELS[status] || 'STATUT INCONNU';
}

export function mlTrainingDecisionLabel(status) {
  return ML_TRAINING_DECISION_LABELS[status] || '–';
}

/** Formate une précision retournée sous forme de ratio [0, 1]. */
export function formatMlAccuracy(value, digits = 1) {
  if (value === null || value === undefined || value === '') return '–';
  const number = Number(value);
  return Number.isFinite(number) ? `${(number * 100).toFixed(digits)} %` : '–';
}

/** Formate un horodatage epoch (secondes) ou ISO du backend. */
export function formatMlTrainingTime(value, includeDate = false) {
  // 0 n'est pas un horodatage d'entraînement valide (valeur par défaut Python None
  // convertie en 0 par certaines sources) : on affiche donc « – ».
  if (value === null || value === undefined || value === '' || value === 0) return '–';
  const date = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
  if (Number.isNaN(date.getTime())) return '–';
  return includeDate
    ? date.toLocaleString('fr-FR')
    : date.toLocaleTimeString('fr-FR');
}

/** Libellé du modèle entraîné, cohérent avec les boutons du panneau Simulation. */
export function mlTrainingModelLabel(modelType) {
  return modelType === 'randomforest'
    ? 'RandomForest'
    : 'Ensemble (RF + Isolation Forest)';
}

/** Détail compact (échantillons / format de dataset) pour les tables et cartes. */
export function mlTrainingDetail(status) {
  if (!status) return '';
  const parts = [];
  if (status.n_samples !== null && status.n_samples !== undefined) {
    const count = Number(status.n_samples);
    if (Number.isFinite(count)) {
      parts.push(`${count.toLocaleString('fr-FR')} échantillons`);
    }
  }
  if (status.dataset_format) {
    parts.push(`format ${status.dataset_format}`);
  }
  return parts.join(' · ');
}

/** Durée lisible du rapport (secondes → « 12,4 s » ou « 2 min 9 s »). */
export function formatMlDuration(value) {
  if (value === null || value === undefined || value === '') return '–';
  const seconds = Number(value);
  if (!Number.isFinite(seconds) || seconds < 0) return '–';
  if (seconds < 60) return `${seconds.toFixed(1).replace('.', ',')} s`;
  const minutes = Math.floor(seconds / 60);
  const remaining = Math.round(seconds - minutes * 60);
  return `${minutes} min ${remaining} s`;
}

const ML_RATING_LABELS = {
  excellent: 'Excellente',
  good: 'Bonne',
  average: 'Moyenne',
  low: 'Faible',
  unknown: 'Non évaluée',
};

/**
 * Rapport compact d'efficacité affiché après un entraînement terminé.
 *
 * Tolère les anciennes réponses /ml/status qui n'exposent pas encore la clé
 * `report` : les métriques sont alors lues directement dans le statut.
 * Renvoie `null` tant que l'entraînement n'est pas terminé.
 */
export function buildMlTrainingReport(status) {
  if (!status || status.status !== 'completed') return null;

  const source = status.report || {};
  const number = (key) => {
    const raw = source[key] ?? status[key] ?? null;
    if (raw === null || raw === undefined || raw === '') return null;
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : null;
  };

  const accuracy = number('accuracy');
  const ratingKey =
    accuracy === null
      ? 'unknown'
      : accuracy >= 0.9
        ? 'excellent'
        : accuracy >= 0.8
          ? 'good'
          : accuracy >= 0.7
            ? 'average'
            : 'low';

  const nSamples = number('n_samples');
  const nNormal = number('n_normal');
  const nAttack = number('n_attack');
  const volumeParts = [];
  if (nSamples !== null) {
    volumeParts.push(`${nSamples.toLocaleString('fr-FR')} échantillons`);
  }
  if (nNormal !== null && nAttack !== null) {
    volumeParts.push(
      `${nNormal.toLocaleString('fr-FR')} normaux / ${nAttack.toLocaleString('fr-FR')} attaques`,
    );
  }
  const datasetFormat = source.dataset_format || status.dataset_format || null;
  if (datasetFormat) volumeParts.push(`format ${datasetFormat}`);

  return {
    model: source.model || mlTrainingModelLabel(status.model_type),
    accuracy,
    precision: number('precision'),
    recall: number('recall'),
    f1: number('f1'),
    ratingKey,
    rating: ML_RATING_LABELS[ratingKey],
    volume: volumeParts.join(' · ') || null,
    duration: formatMlDuration(source.duration_seconds ?? status.duration_seconds),
  };
}
