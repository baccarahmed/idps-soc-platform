import { PERIOD_OPTIONS, useSOCFilters } from '../store.jsx';

/**
 * Sélecteur de période partagé par les vues HIDS et SOC unifié.
 * La valeur est stockée dans le contexte global : changer la période dans une
 * vue la conserve lorsqu'on navigue vers l'autre.
 */
export default function PeriodSelect({ id = 'period-select' }) {
  const { filters, setFilters } = useSOCFilters();
  return (
    <label className="period-select" htmlFor={id}>
      <span className="period-select-label">Période</span>
      <select
        id={id}
        className="select"
        value={filters.period}
        onChange={(event) => setFilters({ period: event.target.value })}
      >
        {PERIOD_OPTIONS.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}
