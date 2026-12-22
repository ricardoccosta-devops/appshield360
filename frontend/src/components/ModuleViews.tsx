import { useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Globe,
  Link2,
  Lock,
  Search,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import type { ScanReport, Severity } from '../types/security';
import { GradeBadge, SeverityBadge } from './SeverityBadge';

export function AccessDiscoveryView({ report }: { report: ScanReport }) {
  const data = report.access_discovery;
  if (!data) return <div className="card">Módulo Access Discovery não executado neste scan.</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label">Endpoints Descobertos</div>
          <div className="kpi-value">{data.total_endpoints}</div>
          <div className="kpi-sub">Probe: {data.live_probe_status}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Sem Autenticação</div>
          <div className="kpi-value" style={{ color: data.unauthenticated_endpoints > 0 ? '#f97316' : '#22c55e' }}>
            {data.unauthenticated_endpoints}
          </div>
          <div className="kpi-sub">{data.sensitive_unauthenticated} sensível(is) exposto(s)</div>
        </div>
        <div className="card">
          <div className="kpi-label">Identidades & Acessos</div>
          <div className="kpi-value">{data.total_principals}</div>
          <div className="kpi-sub">{data.overprivileged_principals} com excesso de privilégio</div>
        </div>
        <div className="card">
          <div className="kpi-label">Integrações Externas</div>
          <div className="kpi-value">{data.integrations.length}</div>
          <div className="kpi-sub">{data.integrations.join(', ') || 'Nenhuma externa'}</div>
        </div>
      </div>

      <div className="card">
        <div className="section-title">
          <Search size={18} color="#38bdf8" /> APIs & Endpoints Descobertos
        </div>
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Método</th>
                <th>Rota</th>
                <th>Autenticação</th>
                <th>Exposição</th>
                <th>Rate Limit</th>
                <th>Risco / Observação</th>
              </tr>
            </thead>
            <tbody>
              {data.endpoints.map((ep, idx) => (
                <tr key={`${ep.method}-${ep.path}-${idx}`}>
                  <td>
                    <span className="pill">{ep.method}</span>
                  </td>
                  <td style={{ fontFamily: 'monospace', color: '#e2e8f0' }}>{ep.path}</td>
                  <td>
                    <span style={{ color: ep.authenticated ? '#86efac' : '#fca5a5', fontWeight: 600 }}>
                      {ep.auth_type}
                    </span>
                  </td>
                  <td>{ep.exposed_internet ? 'Internet' : 'Interno'}</td>
                  <td>{ep.rate_limited ? 'Sim' : 'Não'}</td>
                  <td>
                    {ep.risk_flag ? (
                      <span className="badge badge-high">{ep.risk_flag}</span>
                    ) : (
                      <span style={{ color: '#86efac', fontSize: '0.8rem' }}>OK</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="section-title">
          <Lock size={18} color="#f97316" /> Gaps de Acessos & Permissões (IAM / RBAC)
        </div>
        {data.permission_gaps.length === 0 ? (
          <p style={{ color: '#86efac' }}>Nenhum gap de permissão excessiva detectado.</p>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Severidade</th>
                  <th>Identidade</th>
                  <th>Tipo</th>
                  <th>Problema Identificado</th>
                  <th>Permissões / Recursos</th>
                  <th>Recomendação</th>
                </tr>
              </thead>
              <tbody>
                {data.permission_gaps.map((gap, i) => (
                  <tr key={`${gap.principal_id}-${i}`}>
                    <td>
                      <SeverityBadge severity={gap.severity} />
                    </td>
                    <td style={{ fontWeight: 600 }}>{gap.principal_name}</td>
                    <td>{gap.principal_type}</td>
                    <td>{gap.issue}</td>
                    <td>
                      <div className="pill-list">
                        {gap.permissions.map((p) => (
                          <span key={p} className="pill">
                            {p}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td style={{ color: '#94a3b8' }}>{gap.recommendation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export function VulnerabilityDetectionView({ report }: { report: ScanReport }) {
  const [filter, setFilter] = useState<'all' | Severity>('all');
  const data = report.vulnerability_detection;
  if (!data) return <div className="card">Módulo Vulnerability Detection não executado neste scan.</div>;

  const filtered =
    filter === 'all' ? data.findings : data.findings.filter((f) => f.severity === filter);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label">Total de Vulnerabilidades</div>
          <div className="kpi-value">{data.total_findings}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Críticas</div>
          <div className="kpi-value" style={{ color: '#ef4444' }}>
            {data.by_severity.critical || 0}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Altas</div>
          <div className="kpi-value" style={{ color: '#f97316' }}>
            {data.by_severity.high || 0}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Médias</div>
          <div className="kpi-value" style={{ color: '#eab308' }}>
            {data.by_severity.medium || 0}
          </div>
        </div>
      </div>

      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
          <div className="section-title" style={{ marginBottom: 0 }}>
            <ShieldAlert size={18} color="#ef4444" /> Achados de Segurança & Configurações Inseguras
          </div>
          <select
            className="select-input"
            value={filter}
            onChange={(e) => setFilter(e.target.value as 'all' | Severity)}
          >
            <option value="all">Todas Severidades</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {filtered.map((f) => (
            <div
              key={f.id}
              style={{
                border: '1px solid var(--border-color)',
                borderRadius: 10,
                padding: 14,
                background: 'rgba(11, 15, 25, 0.55)',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <SeverityBadge severity={f.severity} />
                  <strong>{f.title}</strong>
                </div>
                <span className="pill">
                  {f.cwe} • {f.owasp_ref}
                </span>
              </div>
              <div style={{ fontSize: '0.82rem', color: '#94a3b8', marginTop: 8 }}>
                <strong>Ativo:</strong> {f.affected_asset} | <strong>Evidência:</strong> {f.evidence}
              </div>
              <div style={{ fontSize: '0.84rem', marginTop: 6, color: '#e2e8f0' }}>
                <strong>Remediação:</strong> {f.remediation}
              </div>
              <div style={{ fontSize: '0.8rem', marginTop: 6, color: '#38bdf8' }}>
                <strong>Detecção Antecipada (SIEM):</strong> {f.early_detection_signal}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function AttackSurfaceView({ report }: { report: ScanReport }) {
  const data = report.attack_surface;
  if (!data) return <div className="card">Módulo Attack Surface Mapping não executado neste scan.</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label">Exposure Score</div>
          <div className="kpi-value" style={{ color: data.exposure_score >= 60 ? '#ef4444' : '#eab308' }}>
            {data.exposure_score}/100
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Pontos de Entrada Públicos</div>
          <div className="kpi-value">{data.public_entry_points}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Endpoints Admin / Shadow</div>
          <div className="kpi-value" style={{ color: data.shadow_or_admin_endpoints > 0 ? '#f97316' : '#22c55e' }}>
            {data.shadow_or_admin_endpoints}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Portas Abertas</div>
          <div className="kpi-value">{data.open_ports.length}</div>
          <div className="kpi-sub">{data.open_ports.join(', ') || 'Nenhuma informada'}</div>
        </div>
      </div>

      <div className="card">
        <div className="section-title">
          <Globe size={18} color="#38bdf8" /> Mapa da Superfície de Ataque
        </div>
        <div className="grid-2">
          {data.nodes.map((n) => (
            <div
              key={n.id}
              style={{
                border: '1px solid var(--border-color)',
                borderRadius: 10,
                padding: 14,
                background: 'rgba(11, 15, 25, 0.5)',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong style={{ fontFamily: 'monospace', fontSize: '0.86rem' }}>{n.label}</strong>
                <SeverityBadge severity={n.risk_level} />
              </div>
              <div style={{ fontSize: '0.78rem', color: '#94a3b8', marginTop: 6 }}>
                Tipo: <span className="pill">{n.node_type}</span> • Exposição:{' '}
                <strong style={{ color: n.exposure === 'public' ? '#fca5a5' : '#86efac' }}>{n.exposure}</strong>
              </div>
              <div style={{ fontSize: '0.8rem', marginTop: 6, color: '#cbd5e1' }}>{n.details}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function DependencyMappingView({ report }: { report: ScanReport }) {
  const data = report.dependency_mapping;
  if (!data) return <div className="card">Módulo Dependency Mapping não executado neste scan.</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label">Total de Dependências</div>
          <div className="kpi-value">{data.total_dependencies}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Pacotes Vulneráveis (CVEs)</div>
          <div className="kpi-value" style={{ color: data.vulnerable_dependencies > 0 ? '#ef4444' : '#22c55e' }}>
            {data.vulnerable_dependencies}
          </div>
          <div className="kpi-sub">
            {data.advisory_source === 'osv'
              ? 'Fonte: OSV.dev (consulta online)'
              : data.advisory_source === 'osv_degraded'
                ? 'OSV.dev indisponível para parte dos pacotes; usada a base embutida'
                : 'Fonte: base embutida (cobertura limitada; OSV.dev desabilitado)'}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Single Points of Failure</div>
          <div className="kpi-value" style={{ color: '#eab308' }}>
            {data.single_points_of_failure.length}
          </div>
          <div className="kpi-sub">{data.single_points_of_failure.join(', ') || 'Nenhum'}</div>
        </div>
      </div>

      <div className="card">
        <div className="section-title">
          <Link2 size={18} color="#38bdf8" /> Topologia de Dependências & Supply Chain
        </div>
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Componente / Pacote</th>
                <th>Versão</th>
                <th>Ecossistema</th>
                <th>Status</th>
                <th>Advisory / Blast Radius</th>
              </tr>
            </thead>
            <tbody>
              {data.nodes
                .filter((n) => n.ecosystem !== 'application')
                .map((node) => {
                  const edge = data.edges.find((e) => e.target === node.id);
                  return (
                    <tr key={node.id}>
                      <td style={{ fontWeight: 600 }}>{node.name}</td>
                      <td>
                        <span className="pill">{node.version}</span>
                      </td>
                      <td>{node.ecosystem}</td>
                      <td>
                        {node.vulnerable ? (
                          <SeverityBadge severity={node.severity} />
                        ) : (
                          <span className="badge badge-low">Seguro</span>
                        )}
                      </td>
                      <td style={{ color: node.vulnerable ? '#fca5a5' : '#94a3b8' }}>
                        {node.advisory || `Blast radius: ${edge?.blast_radius || 'low'}`}
                        {node.vulnerable && node.fixed_version && (
                          <div style={{ color: '#86efac', marginTop: 4 }}>Corrigido a partir de {node.fixed_version}</div>
                        )}
                      </td>
                    </tr>
                  );
                })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function RiskAssessmentView({ report }: { report: ScanReport }) {
  const data = report.risk_assessment;
  if (!data) return <div className="card">Módulo Risk Assessment não executado neste scan.</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="card" style={{ display: 'flex', alignItems: 'center', gap: 20, flexWrap: 'wrap' }}>
        <GradeBadge grade={data.risk_grade} />
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: '0.82rem', color: '#94a3b8' }}>Postura Geral de Risco</div>
          <div style={{ fontSize: '1.25rem', fontWeight: 700 }}>
            Score {data.overall_risk_score}/100 — {data.posture_status}
          </div>
          <div style={{ fontSize: '0.85rem', color: '#fdba74', marginTop: 4 }}>
            Exposição Financeira Estimada: <strong>{data.estimated_financial_exposure_level}</strong>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="section-title">
          <TrendingUp size={18} color="#eab308" /> Matriz de Riscos Priorizados
        </div>
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Severidade</th>
                <th>Risco</th>
                <th>Score</th>
                <th>Impacto Financeiro</th>
                <th>SLA</th>
                <th>Ação</th>
              </tr>
            </thead>
            <tbody>
              {data.prioritized_risks.map((r) => (
                <tr key={r.rank}>
                  <td>{r.rank}</td>
                  <td>
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td>
                    <strong>{r.title}</strong>
                    <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Origem: {r.module_source}</div>
                  </td>
                  <td style={{ fontWeight: 700 }}>{r.risk_score}</td>
                  <td style={{ fontSize: '0.8rem' }}>{r.financial_impact_tier}</td>
                  <td>
                    <span className="pill">{r.recommended_sla}</span>
                  </td>
                  <td style={{ fontSize: '0.82rem', color: '#cbd5e1' }}>{r.action}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function AIInsightsView({ report }: { report: ScanReport }) {
  const data = report.ai_insights;
  if (!data) return <div className="card">Módulo AI Insights não executado neste scan.</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="card" style={{ borderColor: 'rgba(56, 189, 248, 0.35)' }}>
        <div className="section-title">
          <Bot size={18} color="#38bdf8" /> Sumário Executivo & Proteção Financeira
        </div>
        <p style={{ marginBottom: 10 }}>
          <span className={`badge ${data.source === 'llm' ? 'badge-info' : 'badge-low'}`}>
            {data.source === 'llm' ? `Texto gerado por LLM (${data.llm_model})` : 'Gerado pelo motor de regras'}
          </span>
          <span className="kpi-sub" style={{ marginLeft: 10 }}>
            {data.source === 'llm'
              ? 'Resumo, quick wins e recomendações vêm do modelo a partir de um resumo anonimizado; os playbooks são sempre do motor de regras. Revise antes de agir.'
              : data.llm_status === 'error_fallback'
                ? 'O LLM configurado não respondeu neste scan; o conteúdo abaixo é determinístico.'
                : 'Conteúdo determinístico: nenhum dado deste alvo foi enviado a um modelo de IA.'}
          </span>
        </p>
        <p style={{ color: '#e2e8f0', fontSize: '0.94rem' }}>{data.executive_summary}</p>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="section-title">
            <AlertTriangle size={18} color="#f97316" /> Top 3 Quick Wins
          </div>
          <ul style={{ paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 8, fontSize: '0.88rem' }}>
            {data.top_3_quick_wins.map((win, i) => (
              <li key={i}>{win}</li>
            ))}
          </ul>
        </div>
        <div className="card">
          <div className="section-title">
            <CheckCircle2 size={18} color="#22c55e" /> Arquitetura de Alta Resiliência
          </div>
          <ul style={{ paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 8, fontSize: '0.88rem' }}>
            {data.resilience_recommendations.map((rec, i) => (
              <li key={i}>{rec}</li>
            ))}
          </ul>
        </div>
      </div>

      <div className="card">
        <div className="section-title">Playbooks Inteligentes de Remediação & Detecção Antecipada</div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {data.playbooks.map((pb) => (
            <div
              key={pb.priority}
              style={{
                border: '1px solid var(--border-color)',
                borderRadius: 10,
                padding: 16,
                background: 'rgba(11, 15, 25, 0.6)',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <strong>
                  P{pb.priority}: {pb.title}
                </strong>
                <span className="pill">{pb.resilience_pattern}</span>
              </div>
              <p style={{ fontSize: '0.83rem', color: '#fdba74', marginTop: 6 }}>
                <strong>Impacto Financeiro:</strong> {pb.why_it_matters_financially}
              </p>
              <pre className="code-block">{pb.code_or_config_fix}</pre>
              <div style={{ fontSize: '0.8rem', color: '#38bdf8', marginTop: 8 }}>
                <strong>Regra de Detecção Antecipada:</strong> {pb.detection_rule}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
