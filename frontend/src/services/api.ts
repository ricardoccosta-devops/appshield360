import type { CreateTargetPayload, CurrentUser, DashboardOverview, Role, ScanReport } from '../types/security';

const API_BASE = '/api';
const TOKEN_STORAGE = 'appshield360.session';

export class UnauthorizedError extends Error {}
export class PasswordChangeRequiredError extends Error {}

// sessionStorage keeps the session token out of disk-persisted storage and drops it when the tab closes.
export const session = {
  getToken: (): string | null => sessionStorage.getItem(TOKEN_STORAGE),
  setToken: (token: string): void => sessionStorage.setItem(TOKEN_STORAGE, token),
  clear: (): void => sessionStorage.removeItem(TOKEN_STORAGE),
};

const KNOWN_MESSAGES: Record<string, string> = {
  'Invalid username or password': 'Usuário ou senha inválidos.',
  'Too many failed login attempts': 'Muitas tentativas de login. Aguarde alguns minutos.',
  'Current password is incorrect': 'A senha atual está incorreta.',
  'Insufficient role for this operation': 'Seu perfil não permite esta operação.',
  'Username already exists': 'Já existe um usuário com este nome.',
  'At least one active administrator is required': 'É obrigatório manter ao menos um administrador ativo.',
  'Administrators cannot delete their own account': 'Um administrador não pode excluir a própria conta.',
};

async function describeError(res: Response): Promise<string> {
  if (res.status === 413) return 'Payload excede o tamanho máximo permitido.';
  try {
    const body: unknown = await res.json();
    const detail = (body as { detail?: unknown }).detail;
    if (typeof detail === 'string') return KNOWN_MESSAGES[detail] ?? detail;
    if (Array.isArray(detail)) {
      return detail
        .map((d: { loc?: unknown[]; msg?: string }) => `${(d.loc ?? []).slice(1).join('.')}: ${d.msg ?? ''}`)
        .join('; ');
    }
  } catch {
    // non-JSON error body
  }
  if (res.status === 429) return 'Muitas requisições. Aguarde alguns minutos.';
  return `Erro inesperado da API (${res.status})`;
}

async function request<T>(path: string, options: RequestInit = {}, authenticated = true): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  const token = session.getToken();
  if (authenticated && token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${API_BASE}${path}`, { ...options, cache: 'no-store', headers });
  if (authenticated && res.status === 401) {
    session.clear();
    throw new UnauthorizedError('Sessão expirada ou inválida. Entre novamente.');
  }
  if (!res.ok) {
    const message = await describeError(res);
    if (res.status === 403 && message === 'password_change_required') {
      throw new PasswordChangeRequiredError('É necessário definir uma nova senha.');
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export interface UserChanges {
  role?: Role;
  disabled?: boolean;
  password?: string;
}

export const api = {
  login: async (username: string, password: string): Promise<CurrentUser> => {
    const result = await request<{ token: string; user: CurrentUser }>(
      '/auth/login',
      { method: 'POST', body: JSON.stringify({ username, password }) },
      false,
    );
    session.setToken(result.token);
    return result.user;
  },
  logout: async (): Promise<void> => {
    try {
      await request<unknown>('/auth/logout', { method: 'POST', body: '{}' });
    } catch {
      // the local session is discarded regardless of the server answer
    }
    session.clear();
  },
  me: () => request<CurrentUser>('/auth/me'),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<CurrentUser>('/auth/password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),

  listUsers: () => request<CurrentUser[]>('/users'),
  createUser: (username: string, password: string, role: Role) =>
    request<CurrentUser>('/users', { method: 'POST', body: JSON.stringify({ username, password, role }) }),
  updateUser: (username: string, changes: UserChanges) =>
    request<CurrentUser>(`/users/${encodeURIComponent(username)}`, {
      method: 'PATCH',
      body: JSON.stringify(changes),
    }),
  deleteUser: (username: string) =>
    request<unknown>(`/users/${encodeURIComponent(username)}`, { method: 'DELETE' }),

  getOverview: () => request<DashboardOverview>('/dashboard/overview'),
  listLatestScans: () => request<ScanReport[]>('/scans?latest_only=true'),
  getScan: (scanId: string) => request<ScanReport>(`/scans/${encodeURIComponent(scanId)}`),
  runScan: (targetId: string) =>
    request<ScanReport>('/scans/run', {
      method: 'POST',
      body: JSON.stringify({ target_id: targetId }),
    }),
  createTargetAndScan: (payload: CreateTargetPayload) =>
    request<{ id: string }>('/targets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
};
