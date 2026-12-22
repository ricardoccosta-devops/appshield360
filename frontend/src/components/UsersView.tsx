import { useEffect, useState } from 'react';
import { UserPlus, Users } from 'lucide-react';
import { api } from '../services/api';
import type { UserChanges } from '../services/api';
import type { CurrentUser, Role } from '../types/security';

const ROLE_LABELS: Record<Role, string> = {
  viewer: 'Leitor',
  analyst: 'Analista',
  admin: 'Administrador',
};

interface Props {
  currentUsername: string;
  onFailure: (err: unknown, fallback: string) => void;
  onSuccess: () => void;
}

export function UsersView({ currentUsername, onFailure, onSuccess }: Props) {
  const [users, setUsers] = useState<CurrentUser[]>([]);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>('viewer');
  const [resetFor, setResetFor] = useState<string | null>(null);
  const [resetValue, setResetValue] = useState('');
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    try {
      setUsers(await api.listUsers());
    } catch (err) {
      onFailure(err, 'Falha ao carregar usuários');
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const run = async (action: () => Promise<unknown>, fallback: string) => {
    setBusy(true);
    try {
      await action();
      await refresh();
      onSuccess();
      return true;
    } catch (err) {
      onFailure(err, fallback);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const created = await run(() => api.createUser(username.trim().toLowerCase(), password, role), 'Falha ao criar usuário');
    if (created) {
      setUsername('');
      setPassword('');
      setRole('viewer');
    }
  };

  const update = (target: string, changes: UserChanges) =>
    run(() => api.updateUser(target, changes), 'Falha ao atualizar usuário');

  const handleReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (resetFor && (await update(resetFor, { password: resetValue }))) {
      setResetFor(null);
      setResetValue('');
    }
  };

  const handleDelete = (target: string) => {
    if (window.confirm(`Excluir o usuário ${target}? Esta ação não pode ser desfeita.`)) {
      void run(() => api.deleteUser(target), 'Falha ao excluir usuário');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="card">
        <div className="section-title">
          <UserPlus size={18} color="#38bdf8" /> Novo usuário
        </div>
        <form onSubmit={handleCreate} style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div className="form-group">
            <label htmlFor="new-username">Usuário</label>
            <input
              id="new-username"
              className="text-input"
              autoComplete="off"
              placeholder="nome.sobrenome"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="new-user-password">Senha temporária (mínimo de 12 caracteres)</label>
            <input
              id="new-user-password"
              className="text-input"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="new-user-role">Perfil</label>
            <select
              id="new-user-role"
              className="select-input"
              value={role}
              onChange={(e) => setRole(e.target.value as Role)}
            >
              <option value="viewer">Leitor — somente consulta</option>
              <option value="analyst">Analista — cadastra alvos e executa scans</option>
              <option value="admin">Administrador — usuários e exclusões</option>
            </select>
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy || !username.trim() || !password}>
            Criar usuário
          </button>
        </form>
        <p className="kpi-sub" style={{ marginTop: 10 }}>
          O usuário será obrigado a trocar a senha temporária no primeiro acesso.
        </p>
      </div>

      <div className="card">
        <div className="section-title">
          <Users size={18} color="#38bdf8" /> Usuários e perfis
        </div>
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Usuário</th>
                <th>Perfil</th>
                <th>Situação</th>
                <th>Ações</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.username}>
                  <td style={{ fontWeight: 600 }}>
                    {u.username}
                    {u.username === currentUsername && <span className="pill" style={{ marginLeft: 8 }}>você</span>}
                  </td>
                  <td>
                    <select
                      className="select-input"
                      aria-label={`Perfil de ${u.username}`}
                      value={u.role}
                      disabled={busy}
                      onChange={(e) => void update(u.username, { role: e.target.value as Role })}
                    >
                      {(Object.keys(ROLE_LABELS) as Role[]).map((r) => (
                        <option key={r} value={r}>
                          {ROLE_LABELS[r]}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <span className={`badge ${u.disabled ? 'badge-high' : 'badge-low'}`}>
                      {u.disabled ? 'Desabilitado' : 'Ativo'}
                    </span>
                    {u.must_change_password && (
                      <span className="pill" style={{ marginLeft: 8 }}>
                        senha temporária
                      </span>
                    )}
                  </td>
                  <td>
                    {resetFor === u.username ? (
                      <form onSubmit={handleReset} style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                        <input
                          className="text-input"
                          type="password"
                          autoComplete="new-password"
                          aria-label={`Nova senha temporária de ${u.username}`}
                          placeholder="Nova senha temporária"
                          value={resetValue}
                          onChange={(e) => setResetValue(e.target.value)}
                        />
                        <button type="submit" className="btn btn-primary" disabled={busy || !resetValue}>
                          Confirmar
                        </button>
                        <button type="button" className="btn btn-secondary" onClick={() => setResetFor(null)}>
                          Cancelar
                        </button>
                      </form>
                    ) : (
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                        <button
                          className="btn btn-secondary"
                          disabled={busy}
                          onClick={() => void update(u.username, { disabled: !u.disabled })}
                        >
                          {u.disabled ? 'Reabilitar' : 'Desabilitar'}
                        </button>
                        <button
                          className="btn btn-secondary"
                          disabled={busy}
                          onClick={() => {
                            setResetFor(u.username);
                            setResetValue('');
                          }}
                        >
                          Redefinir senha
                        </button>
                        <button
                          className="btn btn-secondary"
                          disabled={busy || u.username === currentUsername}
                          onClick={() => handleDelete(u.username)}
                        >
                          Excluir
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
