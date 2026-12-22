import { useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  Bot,
  Globe,
  KeyRound,
  Link2,
  LogOut,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { api, PasswordChangeRequiredError, session, UnauthorizedError } from './services/api';
import type {
  CreateTargetPayload,
  CurrentUser,
  DashboardOverview,
  ModuleKey,
  ScanReport,
} from './types/security';
import {
  AccessDiscoveryView,
  AIInsightsView,
  AttackSurfaceView,
  DependencyMappingView,
  RiskAssessmentView,
  VulnerabilityDetectionView,
} from './components/ModuleViews';
import { GradeBadge } from './components/SeverityBadge';
import { NewTargetModal } from './components/NewTargetModal';
import { LoginGate } from './components/LoginGate';
import { PasswordForm } from './components/PasswordForm';
import { UsersView } from './components/UsersView';

const NAV_ITEMS: Array<{ key: ModuleKey; label: string; icon: React.ReactNode; adminOnly?: boolean }> = [
  { key: 'overview', label: 'Visão Executiva', icon: <Activity size={17} /> },
  { key: 'access_discovery', label: 'Access Discovery', icon: <Search size={17} /> },
  { key: 'vulnerability_detection', label: 'Vulnerability Detection', icon: <Shield size={17} /> },
  { key: 'attack_surface', label: 'Attack Surface Mapping', icon: <Globe size={17} /> },
  { key: 'dependency_mapping', label: 'Dependency Mapping', icon: <Link2 size={17} /> },
  { key: 'risk_assessment', label: 'Risk Assessment', icon: <BarChart3 size={17} /> },
  { key: 'ai_insights', label: 'AI Insights', icon: <Bot size={17} /> },
  { key: 'users', label: 'Usuários', icon: <Users size={17} />, adminOnly: true },
];

const ROLE_LABELS = { viewer: 'Leitor', analyst: 'Analista', admin: 'Administrador' } as const;

export function App() {
  const [activeTab, setActiveTab] = useState<ModuleKey>('overview');
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [selectedTargetId, setSelectedTargetId] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [scanning, setScanning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [showNewModal, setShowNewModal] = useState<boolean>(false);
  const [showPasswordForm, setShowPasswordForm] = useState<boolean>(false);
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [restoringSession, setRestoringSession] = useState<boolean>(() => session.getToken() !== null);

  const canWrite = user !== null && user.role !== 'viewer';
  const isAdmin = user?.role === 'admin';
  const ready = user !== null && !user.must_change_password;

  const resetWorkspace = () => {
    setOverview(null);
    setScans([]);
    setSelectedTargetId('');
    setActiveTab('overview');
    setShowNewModal(false);
    setShowPasswordForm(false);
    setError(null);
    setLoading(true);
  };

  const handleFailure = (err: unknown, fallback: string) => {
    if (err instanceof UnauthorizedError) {
      resetWorkspace();
      setUser(null);
      return;
    }
    if (err instanceof PasswordChangeRequiredError) {
      setUser((current) => (current ? { ...current, must_change_password: true } : current));
      return;
    }
    setError(err instanceof Error ? err.message : fallback);
  };

  const handleLogout = async () => {
    await api.logout();
    resetWorkspace();
    setUser(null);
  };

  const loadData = async (preferTargetId?: string) => {
    try {
      setError(null);
      const [ov, sc] = await Promise.all([api.getOverview(), api.listLatestScans()]);
      setOverview(ov);
      setScans(sc);
      if (preferTargetId) {
        setSelectedTargetId(preferTargetId);
      } else if (!selectedTargetId && sc.length > 0) {
        setSelectedTargetId(sc[0].target_id);
      }
    } catch (err) {
      handleFailure(err, 'Erro ao conectar com a API do AppShield360');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!session.getToken()) return;
    api
      .me()
      .then(setUser)
      .catch(() => session.clear())
      .finally(() => setRestoringSession(false));
  }, []);

  useEffect(() => {
    if (ready) void loadData();
  }, [ready]);

  const currentReport = scans.find((s) => s.target_id === selectedTargetId) || scans[0] || null;

  const handleRescan = async () => {
    if (!currentReport) return;
    setScanning(true);
    try {
      await api.runScan(currentReport.target_id);
      await loadData(currentReport.target_id);
    } catch (err) {
      handleFailure(err, 'Falha ao executar o scan');
    } finally {
      setScanning(false);
    }
  };

  const handleCreateTarget = async (payload: CreateTargetPayload) => {
    try {
      return await api.createTargetAndScan(payload);
    } catch (err) {
      if (err instanceof UnauthorizedError || err instanceof PasswordChangeRequiredError) {
        handleFailure(err, '');
      }
      throw err;
    }
  };

  if (restoringSession) {
    return <div className="card" style={{ margin: 40 }}>Restaurando sessão...</div>;
  }

  if (!user) {
    return <LoginGate onAuthenticated={setUser} />;
  }

  if (user.must_change_password) {
    return <PasswordForm forced onChanged={setUser} onCancel={() => void handleLogout()} />;
  }

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1>AppShield360</h1>
            <p>Discover. Analyze. Protect.</p>
          </div>
        </div>

        <div className="nav-section-label">Módulos da Plataforma</div>
        {NAV_ITEMS.filter((item) => !item.adminOnly || isAdmin).map((item) => (
          <button
            key={item.key}
            className={`nav-btn ${activeTab === item.key ? 'active' : ''}`}
            onClick={() => {
              setError(null);
              setActiveTab(item.key);
            }}
          >
            {item.icon}
            <span>{item.label}</span>
          </button>
        ))}

        <div style={{ marginTop: 'auto', padding: '12px', borderTop: '1px solid var(--border-color)' }}>
          <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>{user.username}</div>
          <div style={{ fontSize: '0.74rem', color: 'var(--accent)', marginBottom: 8 }}>
            {ROLE_LABELS[user.role]}
          </div>
          <button className="nav-btn" onClick={() => setShowPasswordForm(true)}>
            <KeyRound size={17} />
            <span>Trocar senha</span>
          </button>
          <button className="nav-btn" onClick={() => void handleLogout()}>
            <LogOut size={17} />
            <span>Sair</span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <h2 style={{ fontSize: '1.35rem', fontWeight: 700 }}>
              {NAV_ITEMS.find((n) => n.key === activeTab)?.label}
            </h2>
            <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
              {activeTab === 'users'
                ? 'Contas individuais e perfis de acesso à plataforma'
                : currentReport
                  ? `Alvo selecionado: ${currentReport.target_name} (${currentReport.environment})`
                  : 'Carregando inventário de aplicações...'}
            </p>
          </div>

          {activeTab !== 'users' && (
            <div className="topbar-controls">
              {overview && overview.latest_scans.length > 0 && (
                <select
                  className="select-input"
                  aria-label="Alvo selecionado"
                  value={selectedTargetId}
                  onChange={(e) => setSelectedTargetId(e.target.value)}
                >
                  {overview.latest_scans.map((t) => (
                    <option key={t.target_id} value={t.target_id}>
                      {t.target_name} (Grade {t.risk_grade})
                    </option>
                  ))}
                </select>
              )}

              {canWrite && (
                <>
                  <button
                    className="btn btn-secondary"
                    onClick={handleRescan}
                    disabled={scanning || !currentReport}
                  >
                    <RefreshCw size={15} className={scanning ? 'spin' : ''} />
                    {scanning ? 'Escaneando...' : 'Re-executar Scan'}
                  </button>

                  <button className="btn btn-primary" onClick={() => setShowNewModal(true)}>
                    <Plus size={16} />
                    Novo Target
                  </button>
                </>
              )}
            </div>
          )}
        </header>

        {error && (
          <div className="card" role="alert" style={{ borderColor: '#ef4444', marginBottom: 20, color: '#fca5a5' }}>
            {error}
          </div>
        )}

        {activeTab === 'users' && isAdmin ? (
          <UsersView currentUsername={user.username} onFailure={handleFailure} onSuccess={() => setError(null)} />
        ) : loading ? (
          <div className="card">Carregando análises de segurança do AppShield360...</div>
        ) : activeTab === 'overview' && overview ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
            <div className="kpi-grid">
              <div className="card">
                <div className="kpi-label">Risk Score Médio</div>
                <div className="kpi-value" style={{ color: overview.average_risk_score >= 65 ? '#ef4444' : '#eab308' }}>
                  {overview.average_risk_score}/100
                </div>
                <div className="kpi-sub">{overview.total_targets} aplicações monitoradas</div>
              </div>
              <div className="card">
                <div className="kpi-label">Vulnerabilidades Críticas / Altas</div>
                <div className="kpi-value" style={{ color: '#ef4444' }}>
                  {overview.critical_vulnerabilities + overview.high_vulnerabilities}
                </div>
                <div className="kpi-sub">
                  {overview.critical_vulnerabilities} Críticas • {overview.high_vulnerabilities} Altas
                </div>
              </div>
              <div className="card">
                <div className="kpi-label">Endpoints Sem Autenticação</div>
                <div className="kpi-value" style={{ color: '#f97316' }}>
                  {overview.unauthenticated_endpoints}
                </div>
                <div className="kpi-sub">Exposição de APIs / Rotas Admin</div>
              </div>
              <div className="card">
                <div className="kpi-label">Identidades Super-Privilegiadas</div>
                <div className="kpi-value" style={{ color: '#eab308' }}>
                  {overview.overprivileged_principals}
                </div>
                <div className="kpi-sub">{overview.vulnerable_dependencies} dependências com CVEs</div>
              </div>
            </div>

            <div className="card">
              <div className="section-title">Portfólio de Aplicações Avaliadas</div>
              <div className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>Aplicação</th>
                      <th>Ambiente</th>
                      <th>Grade</th>
                      <th>Risk Score</th>
                      <th>Exposição Financeira</th>
                      <th>Achados</th>
                      <th>Ação</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.latest_scans.map((item) => (
                      <tr key={item.scan_id}>
                        <td style={{ fontWeight: 600 }}>{item.target_name}</td>
                        <td>
                          <span className="pill">{item.environment}</span>
                        </td>
                        <td>
                          <GradeBadge grade={item.risk_grade} />
                        </td>
                        <td style={{ fontWeight: 700 }}>{item.risk_score}</td>
                        <td>{item.financial_exposure}</td>
                        <td>{item.total_findings}</td>
                        <td>
                          <button
                            className="btn btn-secondary"
                            onClick={() => {
                              setSelectedTargetId(item.target_id);
                              setActiveTab('risk_assessment');
                            }}
                          >
                            Inspecionar
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        ) : currentReport ? (
          <>
            {activeTab === 'access_discovery' && <AccessDiscoveryView report={currentReport} />}
            {activeTab === 'vulnerability_detection' && <VulnerabilityDetectionView report={currentReport} />}
            {activeTab === 'attack_surface' && <AttackSurfaceView report={currentReport} />}
            {activeTab === 'dependency_mapping' && <DependencyMappingView report={currentReport} />}
            {activeTab === 'risk_assessment' && <RiskAssessmentView report={currentReport} />}
            {activeTab === 'ai_insights' && <AIInsightsView report={currentReport} />}
          </>
        ) : (
          <div className="card">Nenhum relatório encontrado.</div>
        )}
      </main>

      {showNewModal && (
        <NewTargetModal
          onClose={() => setShowNewModal(false)}
          onSubmit={handleCreateTarget}
          onCreated={(newId) => {
            setShowNewModal(false);
            void loadData(newId);
            setActiveTab('risk_assessment');
          }}
        />
      )}

      {showPasswordForm && (
        <PasswordForm
          forced={false}
          onChanged={(updated) => {
            setUser(updated);
            setShowPasswordForm(false);
          }}
          onCancel={() => setShowPasswordForm(false)}
        />
      )}
    </div>
  );
}

export default App;
