import { useState } from 'react';
import { api } from '../services/api';
import type { CurrentUser } from '../types/security';

const MIN_PASSWORD_LENGTH = 12;

interface Props {
  forced: boolean;
  onChanged: (user: CurrentUser) => void;
  onCancel: () => void;
}

export function PasswordForm({ forced, onChanged, onCancel }: Props) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (next.length < MIN_PASSWORD_LENGTH) {
      setError(`A nova senha precisa ter ao menos ${MIN_PASSWORD_LENGTH} caracteres.`);
      return;
    }
    if (next !== confirmation) {
      setError('A confirmação não confere com a nova senha.');
      return;
    }
    setSaving(true);
    setError(null);
    try {
      onChanged(await api.changePassword(current, next));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Não foi possível alterar a senha.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" style={forced ? { background: 'var(--bg-primary)' } : undefined}>
      <form className="modal-card" style={{ maxWidth: 440 }} onSubmit={handleSubmit}>
        <h3>{forced ? 'Defina uma nova senha' : 'Trocar senha'}</h3>
        {forced && (
          <p className="kpi-sub" style={{ marginTop: 6 }}>
            Sua senha atual é temporária. Escolha uma senha própria para liberar o acesso.
          </p>
        )}

        <div className="form-group" style={{ marginTop: 14 }}>
          <label htmlFor="current-password">Senha atual</label>
          <input
            id="current-password"
            className="text-input"
            type="password"
            autoComplete="current-password"
            autoFocus
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </div>
        <div className="form-group" style={{ marginTop: 12 }}>
          <label htmlFor="new-password">Nova senha (mínimo de {MIN_PASSWORD_LENGTH} caracteres)</label>
          <input
            id="new-password"
            className="text-input"
            type="password"
            autoComplete="new-password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        </div>
        <div className="form-group" style={{ marginTop: 12 }}>
          <label htmlFor="confirm-password">Confirme a nova senha</label>
          <input
            id="confirm-password"
            className="text-input"
            type="password"
            autoComplete="new-password"
            value={confirmation}
            onChange={(e) => setConfirmation(e.target.value)}
          />
        </div>

        {error && (
          <p role="alert" style={{ color: '#fca5a5', fontSize: '0.84rem', marginTop: 10 }}>
            {error}
          </p>
        )}

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 18 }}>
          <button type="button" className="btn btn-secondary" onClick={onCancel}>
            {forced ? 'Sair' : 'Cancelar'}
          </button>
          <button type="submit" className="btn btn-primary" disabled={saving || !current || !next || !confirmation}>
            {saving ? 'Salvando...' : 'Salvar nova senha'}
          </button>
        </div>
      </form>
    </div>
  );
}
