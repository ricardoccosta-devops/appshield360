import { useState } from 'react';
import { X } from 'lucide-react';
import type { CreateTargetPayload } from '../types/security';

interface Props {
  onClose: () => void;
  onCreated: (targetId: string) => void;
  onSubmit: (payload: CreateTargetPayload) => Promise<{ id: string }>;
}

export function NewTargetModal({ onClose, onCreated, onSubmit }: Props) {
  const [name, setName] = useState('');
  const [baseUrl, setBaseUrl] = useState('https://app.empresa.example');
  const [environment, setEnvironment] = useState<'production' | 'staging' | 'development'>('production');
  const [criticality, setCriticality] = useState<'mission_critical' | 'high' | 'medium' | 'low'>('high');
  const [endpointPath, setEndpointPath] = useState('/api/v1/admin/users');
  const [endpointAuth, setEndpointAuth] = useState('none');
  const [httpsEnforced, setHttpsEnforced] = useState(true);
  const [wafEnabled, setWafEnabled] = useState(false);
  const [siemEnabled, setSiemEnabled] = useState(false);
  const [wildcardPerm, setWildcardPerm] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const payload: CreateTargetPayload = {
        name: name.trim(),
        description: 'Aplicação cadastrada via AppShield360 Discovery Console',
        base_url: baseUrl.trim() || undefined,
        environment,
        business_criticality: criticality,
        owner_team: 'Security & Platform',
        enable_live_passive_probe: false,
        endpoints: [
          {
            path: endpointPath.trim() || '/api/v1/health',
            method: 'GET',
            auth_type: endpointAuth,
            exposed_internet: true,
            rate_limited: false,
            sensitive_data: endpointPath.includes('admin') || endpointPath.includes('user'),
          },
        ],
        principals: [
          {
            principal_id: 'svc-app-runner',
            principal_type: 'service_account',
            name: 'svc-app-runner',
            permissions: wildcardPerm ? ['*', 'db:admin'] : ['app:read'],
            resources: wildcardPerm ? ['*'] : ['app-bucket'],
            mfa_enabled: !wildcardPerm,
            last_active_days: 2,
            cross_account: wildcardPerm,
          },
        ],
        dependencies: [
          { name: 'requests', version: '2.25.0', ecosystem: 'pip', criticality: 'normal' },
          {
            name: 'app-postgres',
            version: '15.0',
            ecosystem: 'database',
            target_service: 'Primary Database',
            criticality: 'mission_critical',
          },
        ],
        infrastructure: {
          https_enforced: httpsEnforced,
          tls_version: httpsEnforced ? 'TLS 1.3' : 'None',
          cors_allowed_origins: ['*'],
          cors_allow_credentials: false,
          waf_enabled: wafEnabled,
          security_headers: {},
          open_ports: httpsEnforced ? [443] : [80, 5432],
          public_storage_buckets: [],
          privileged_containers: false,
          secrets_in_env_or_code: [],
          logging_and_siem_enabled: siemEnabled,
        },
      };
      const res = await onSubmit(payload);
      onCreated(res.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha ao criar o target.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
          <h3>Novo Target para Análise Modular</h3>
          <button className="btn btn-secondary" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="form-grid">
            <div className="form-group">
              <label>Nome da Aplicação</label>
              <input
                className="text-input"
                required
                placeholder="Ex: Billing Gateway API"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label>URL Base</label>
              <input
                className="text-input"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label>Ambiente</label>
              <select
                className="select-input"
                value={environment}
                onChange={(e) => setEnvironment(e.target.value as 'production' | 'staging' | 'development')}
              >
                <option value="production">Production</option>
                <option value="staging">Staging</option>
                <option value="development">Development</option>
              </select>
            </div>
            <div className="form-group">
              <label>Criticidade de Negócio</label>
              <select
                className="select-input"
                value={criticality}
                onChange={(e) =>
                  setCriticality(e.target.value as 'mission_critical' | 'high' | 'medium' | 'low')
                }
              >
                <option value="mission_critical">Mission Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div className="form-group">
              <label>Endpoint Principal</label>
              <input
                className="text-input"
                value={endpointPath}
                onChange={(e) => setEndpointPath(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label>Autenticação do Endpoint</label>
              <select
                className="select-input"
                value={endpointAuth}
                onChange={(e) => setEndpointAuth(e.target.value)}
              >
                <option value="none">None (Sem Autenticação)</option>
                <option value="oauth2">OAuth2 / OIDC</option>
                <option value="jwt">JWT Bearer</option>
                <option value="basic">Basic Auth</option>
              </select>
            </div>
          </div>

          <div style={{ marginTop: 14 }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={httpsEnforced}
                onChange={(e) => setHttpsEnforced(e.target.checked)}
              />
              HTTPS / TLS 1.3 Habilitado
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={wafEnabled}
                onChange={(e) => setWafEnabled(e.target.checked)}
              />
              WAF Habilitado na Borda
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={siemEnabled}
                onChange={(e) => setSiemEnabled(e.target.checked)}
              />
              Logs & SIEM (Detecção Antecipada) Habilitados
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={wildcardPerm}
                onChange={(e) => setWildcardPerm(e.target.checked)}
              />
              Simular Service Account com Permissão Wildcard (*)
            </label>
          </div>

          {error && (
            <p role="alert" style={{ color: '#fca5a5', fontSize: '0.84rem', marginTop: 14 }}>
              {error}
            </p>
          )}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 20 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancelar
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? 'Analisando...' : 'Criar & Executar Scan'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
