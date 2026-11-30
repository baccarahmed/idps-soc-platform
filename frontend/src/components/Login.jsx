import { useState } from 'react';
import { ShieldAlert } from 'lucide-react';

export default function Login({ onLogin }) {
  const [apiKey, setApiKeyInput] = useState('');
  const [error, setError] = useState('');
  const [checking, setChecking] = useState(false);
  // SECURITE (P2-6) : protection force brute côté frontend.
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [lockoutUntil, setLockoutUntil] = useState(0);

  const LOCKOUT_LIMIT = 3;
  const LOCKOUT_MS = 30 * 1000; // 30 secondes

  const isLocked = lockoutUntil > Date.now();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (isLocked) {
      const remaining = Math.ceil((lockoutUntil - Date.now()) / 1000);
      setError(`Trop de tentatives. Réessayez dans ${remaining} s.`);
      return;
    }
    if (!apiKey.trim()) {
      setError('Veuillez saisir une clé API.');
      return;
    }
    setChecking(true);
    try {
      // SECURITE (P0-3) : la clé est envoyée au backend qui, si elle est
      // valide, définit un cookie HttpOnly (soc_api_key). Le frontend ne
      // stocke jamais la clé (ni localStorage, ni variable JS).
      const base = import.meta.env.VITE_API_URL || 'http://localhost:8001';
      const res = await fetch(`${base}/auth/login`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ api_key: apiKey.trim() }),
      });
      if (res.ok) {
        setFailedAttempts(0);
        onLogin();
      } else if (res.status === 401 || res.status === 403) {
        const next = failedAttempts + 1;
        setFailedAttempts(next);
        if (next >= LOCKOUT_LIMIT) {
          setLockoutUntil(Date.now() + LOCKOUT_MS);
          setError(`Clé API invalide. Compte verrouillé ${LOCKOUT_MS / 1000} s (trop de tentatives).`);
        } else {
          setError(`Clé API invalide. Tentative ${next}/${LOCKOUT_LIMIT}.`);
        }
      } else {
        setError(`Erreur serveur (${res.status}).`);
      }
    } catch {
      setError('Impossible de joindre l\'API SOC. Vérifiez que le backend est démarré.');
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="login-panel">
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 20 }}>
        <ShieldAlert size={28} style={{ color: 'var(--sev-low)' }} />
        <h1>Connexion — Console Analyste</h1>
      </div>
      <p>
        Saisissez la clé API SOC pour accéder au tableau de bord. L'authentification
        utilise un cookie HttpOnly côté backend ; aucune clé n'est stockée
        dans le navigateur (ni localStorage, ni variable JS).
      </p>
      {error && <div className="login-error">{error}</div>}
      <form className="login-form" onSubmit={handleSubmit}>
        <label>Clé API SOC (X-API-Key)</label>
        <input
          type="password"
          placeholder="Ex: SOC_API_KEY depuis l'environnement"
          value={apiKey}
          onChange={(e) => setApiKeyInput(e.target.value)}
          autoComplete="off"
        />
        <button type="submit" className="btn-primary" disabled={!apiKey.trim() || checking || isLocked}>
          {isLocked ? `Verrouillé (${Math.ceil((lockoutUntil - Date.now()) / 1000)} s)` : checking ? 'Vérification…' : 'Se connecter'}
        </button>
      </form>
    </div>
  );
}
