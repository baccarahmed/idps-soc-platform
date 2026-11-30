import { describe, expect, it } from 'vitest';
import {
  buildMlTrainingReport,
  formatMlAccuracy,
  formatMlDuration,
  formatMlTrainingTime,
  mlTrainingDecisionLabel,
  mlTrainingDetail,
  mlTrainingLabel,
  mlTrainingModelLabel,
} from './mlTraining';

describe('mlTraining', () => {
  it('formate les libellés de statut et de décision', () => {
    expect(mlTrainingLabel('completed')).toBe('TERMINÉ');
    expect(mlTrainingLabel('inconnu')).toBe('STATUT INCONNU');
    expect(mlTrainingDecisionLabel('running')).toBe('en cours');
  });

  it('convertit la précision en pourcentage', () => {
    expect(formatMlAccuracy(0.8734)).toBe('87.3 %');
    expect(formatMlAccuracy(null)).toBe('–');
    expect(formatMlAccuracy('invalide')).toBe('–');
  });

  it('formate les horodatages epoch seconds', () => {
    expect(formatMlTrainingTime(null)).toBe('–');
    expect(formatMlTrainingTime(0)).toBe('–');
    expect(formatMlTrainingTime(1700000000)).toMatch(/\d{2}:\d{2}:\d{2}/);
  });

  it('décrit le modèle et le dataset utilisés', () => {
    expect(mlTrainingModelLabel('randomforest')).toBe('RandomForest');
    expect(mlTrainingModelLabel('ensemble')).toBe('Ensemble (RF + Isolation Forest)');
    const detail = mlTrainingDetail({
      n_samples: 3000,
      dataset_format: 'unsw-nb15',
    });
    expect(detail).toMatch(/3.*000 échantillons · format unsw-nb15/);
  });
});

describe('buildMlTrainingReport', () => {
  const completed = {
    status: 'completed',
    model_type: 'ensemble',
    report: {
      model: 'Ensemble (RF + Isolation Forest)',
      accuracy: 0.8725,
      precision: 0.8811,
      recall: 0.869,
      f1: 0.8749,
      n_samples: 2000,
      n_normal: 1000,
      n_attack: 1000,
      dataset_format: 'unsw-nb15',
      duration_seconds: 129.4,
      rating: 'bonne',
    },
  };

  it('n’affiche rien tant que l’entraînement n’est pas terminé', () => {
    expect(buildMlTrainingReport(null)).toBeNull();
    expect(buildMlTrainingReport({ status: 'running' })).toBeNull();
  });

  it('construit le rapport compact avec les métriques et le volume', () => {
    const report = buildMlTrainingReport(completed);
    expect(report.model).toBe('Ensemble (RF + Isolation Forest)');
    expect(formatMlAccuracy(report.accuracy)).toBe('87.3 %');
    expect(formatMlAccuracy(report.precision)).toBe('88.1 %');
    expect(formatMlAccuracy(report.recall)).toBe('86.9 %');
    expect(formatMlAccuracy(report.f1)).toBe('87.5 %');
    expect(report.ratingKey).toBe('good');
    expect(report.rating).toBe('Bonne');
    expect(report.volume).toMatch(/2\s000 échantillons · 1\s000 normaux \/ 1\s000 attaques · format unsw-nb15/);
    expect(report.duration).toBe('2 min 9 s');
  });

  it('reprend les champs plats pour une ancienne réponse /ml/status', () => {
    const report = buildMlTrainingReport({
      status: 'completed',
      model_type: 'randomforest',
      accuracy: 0.95,
      n_samples: 3000,
      duration_seconds: 12.4,
    });
    expect(report.model).toBe('RandomForest');
    expect(report.ratingKey).toBe('excellent');
    expect(report.volume).toMatch(/3\s000 échantillons/);
    expect(report.duration).toBe('12,4 s');
    expect(report.precision).toBeNull();
  });

  it('gère une métrique absente sans inventer de valeur', () => {
    const report = buildMlTrainingReport({
      status: 'completed',
      report: { accuracy: 'invalide' },
    });
    expect(report.ratingKey).toBe('unknown');
    expect(report.rating).toBe('Non évaluée');
    expect(report.duration).toBe('–');
    expect(report.volume).toBeNull();
  });
});

describe('formatMlDuration', () => {
  it('formate les secondes et les minutes en français', () => {
    expect(formatMlDuration(12.44)).toBe('12,4 s');
    expect(formatMlDuration(129.4)).toBe('2 min 9 s');
    expect(formatMlDuration(null)).toBe('–');
    expect(formatMlDuration(-1)).toBe('–');
  });
});
