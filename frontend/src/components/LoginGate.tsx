import { useState } from 'react';
import { KeyRound, ShieldCheck } from 'lucide-react';
import { api } from '../services/api';
import type { CurrentUser } from '../types/security';

export function LoginGate({ onAuthenticated }: { onAuthenticated: (user: CurrentUser) => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) return;
    setChecking(true);
    setError(null);
    try {
      onAuthenticated(await api.login(username.trim(), password));
    } catch (err) {
      setPassword('');
      setError(err instanceof Error ? err.message : 'Não foi possível entrar.');
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="modal-backdrop" style={{ background: 'var(--bg-primary)' }}>
      <form className="modal-card" style={{ maxWidth: 420 }} onSubmit={handleSubmit}>
        <div className="brand" style={{ padding: '0 0 16px' }}>
          <div className="brand-icon">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1>AppShield360</h1>
            <p>Discover. Analyze. Protect.</p>
          </div>
        </div>

        <div className="form-group">
          <label htmlFor="username">Usuário</label>
          <input
            id="username"
            className="text-input"
            autoComplete="username"
            autoFocus
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
        </div>
        <div className="form-group" style={{ marginTop: 12 }}>
          <label htmlFor="password">Senha</label>
          <input
            id="password"
            className="text-input"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>

        {error && (
          <p role="alert" style={{ color: '#fca5a5', fontSize: '0.84rem', marginTop: 10 }}>
            {error}
          </p>
        )}

        <button
          type="submit"
          className="btn btn-primary"
          style={{ marginTop: 16, width: '100%', justifyContent: 'center' }}
          disabled={checking || !username.trim() || !password}
        >
          <KeyRound size={16} />
          {checking ? 'Validando...' : 'Entrar'}
        </button>
      </form>
    </div>
  );
}
