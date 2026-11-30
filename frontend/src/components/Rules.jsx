import { useState, useEffect } from 'react';
import { AlertCircle, Pencil, Pause, Play } from 'lucide-react';
import { apiFetch, endpoints, invalidateApiCache } from '../api';
import { FreshnessBadge } from '../utils.jsx';

export default function Rules() {
  const [rules, setRules] = useState([]);
  const [selected, setSelected] = useState(null);
  const [yamlText, setYamlText] = useState('');
  const [error, setError] = useState(null);
  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);

  const load = async () => {
    setLoading(true);
    try {
      const data = await apiFetch(endpoints.rules);
      setRules(data || []);
      setLastUpdated(new Date());
      setError(null);
    } catch (err) {
      setError(err.message);
      setRules([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const selectRule = (id) => {
    const rule = rules.find((r) => r.id === id);
    setSelected(rule);
    if (rule) {
      setYamlText([
        `id: ${rule.id}`,
        `name: "${rule.name}"`,
        `type: ${rule.type}`,
        `severity: ${rule.severity}`,
        `enabled: ${rule.enabled}`,
        `window_seconds: ${rule.window_seconds || 60}`,
        `threshold: ${rule.threshold || 1}`,
        `group_by: ${JSON.stringify(rule.group_by || ['src_ip'])}`,
        `mitre: ${JSON.stringify(rule.mitre || [])}`,
        `playbook: ${rule.playbook || 'null'}`,
        '# Éditez ci-dessous puis cliquez sur Enregistrer',
      ].join('\n'));
    } else {
      setYamlText('');
    }
  };

  const confirmAction = (message) => window.confirm(message);

  const saveRule = async () => {
    if (!selected) return;
    if (!confirmAction(`Confirmez l'enregistrement de la règle "${selected.id}" ?`)) {
      return;
    }
    setSaving(true);
    try {
      const parsed = {};
      yamlText.split('\n').forEach((line) => {
        const idx = line.indexOf(':');
        if (idx > 0) {
          const key = line.slice(0, idx).trim();
          let val = line.slice(idx + 1).trim();
          if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
          else if (val === 'true') val = true;
          else if (val === 'false') val = false;
          else if (!isNaN(Number(val))) val = Number(val);
          else if (val.startsWith('[')) val = JSON.parse(val);
          parsed[key] = val;
        }
      });
      await apiFetch(endpoints.ruleUpdate(selected.id), {
        method: 'PUT',
        body: JSON.stringify(parsed),
      });
      invalidateApiCache('GET:/rules');
      await load();
      setSelected(null);
      setYamlText('');
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const toggleRule = async (id) => {
    const rule = rules.find((r) => r.id === id);
    if (!rule) return;
    if (!confirmAction(`${rule.enabled ? 'Désactiver' : 'Activer'} la règle "${id}" ?`)) {
      return;
    }
    setSaving(true);
    try {
      await apiFetch(endpoints.ruleToggle(id), {
        method: 'PUT',
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      invalidateApiCache('GET:/rules');
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const toggleAll = async (enable) => {
    if (!confirmAction(`${enable ? 'Activer' : 'Désactiver'} toutes les règles ?`)) return;
    setSaving(true);
    try {
      await Promise.all(rules.map((r) =>
        apiFetch(endpoints.ruleToggle(r.id), {
          method: 'PUT',
          body: JSON.stringify({ enabled: enable }),
        })
      ));
      invalidateApiCache('GET:/rules');
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <section>
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <p>Déclarations de corrélation IDPS (YAML). Modifiez, activez ou désactivez une règle.</p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {lastUpdated && <FreshnessBadge lastUpdated={lastUpdated} />}
          <button className="btn-primary btn-sm" onClick={() => toggleAll(true)}>
            Tout activer
          </button>
          <button className="btn-primary btn-sm" onClick={() => toggleAll(false)}>
            Tout désactiver
          </button>
        </div>
      </div>
      {error && <div className="error-banner"><AlertCircle size={20} /><span>{error}</span></div>}
      {loading && <div className="empty-state" style={{ padding: 20 }}>Chargement des règles…</div>}

      <div className="grid grid-2">
        <div className="card table-card">
          <div className="card-header">
            <span className="card-label">Règles déclaratives</span>
            <span className="card-badge badge-info">{rules.length}</span>
          </div>
          <div className="table-wrap">
            <table className="data-table data-table-dense">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Type</th>
                  <th>Sévérité</th>
                  <th>État</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {rules.length ? (
                  rules.map((r) => (
                    <tr key={r.id}>
                      <td className="text-mono">{r.id}</td>
                      <td>{r.type}</td>
                      <td>
                        <span className={`sev-chip sev-${r.severity?.toLowerCase() || 'info'}`}>
                          {r.severity}
                        </span>
                      </td>
                      <td>
                        <span className={`status-chip status-${r.enabled ? 'online' : 'offline'}-chip`}>
                          ● {r.enabled ? 'Actif' : 'Inactif'}
                        </span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            className="btn-icon"
                            aria-label={`Éditer la règle ${r.id}`}
                            title={`Éditer ${r.id}`}
                            onClick={() => selectRule(r.id)}
                          >
                            <Pencil size={15} aria-hidden="true" />
                          </button>
                          <button
                            className="btn-icon"
                            aria-label={`${r.enabled ? 'Désactiver' : 'Activer'} la règle ${r.id}`}
                            title={`${r.enabled ? 'Désactiver' : 'Activer'} ${r.id}`}
                            onClick={() => toggleRule(r.id)}
                          >
                            {r.enabled
                              ? <Pause size={15} aria-hidden="true" />
                              : <Play size={15} aria-hidden="true" />}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan="5" className="empty-state">Aucune règle configurée</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card editor-card">
          <div className="card-header">
            <span className="card-label">Éditeur YAML</span>
            <span className="card-badge badge-info">{selected?.id || 'Aucune'}</span>
          </div>
          <div className="code-wrap">
            {selected ? (
              <textarea
                id="editorYaml"
                aria-label={`Contenu YAML de la règle ${selected.id}`}
                value={yamlText}
                onChange={(e) => setYamlText(e.target.value)}
                rows={14}
                spellCheck={false}
                className="editor-textarea"
              />
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '100%', color: 'var(--text-dim)' }}>
                <Pencil size={32} style={{ color: 'var(--text-dim)', marginBottom: 12 }} aria-hidden="true" />
                <div style={{ fontSize: 13 }}>Sélectionnez une règle à éditer</div>
              </div>
            )}
          </div>
          <div className="card-footer">
            <div style={{ display: 'flex', gap: 10 }}>
              <button
                className="btn-primary btn-sm"
                onClick={saveRule}
                disabled={!selected || saving}
              >
                {saving ? 'Enregistrement…' : 'Enregistrer'}
              </button>
              <button
                className="btn-outline btn-sm"
                onClick={() => {
                  setSelected(null);
                  setYamlText('');
                }}
              >
                Annuler
              </button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
