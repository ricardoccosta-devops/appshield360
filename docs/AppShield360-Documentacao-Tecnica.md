# AppShield360 — Documentação Técnica para Reconstrução

**Tagline:** *Discover. Analyze. Protect.*
**Descrição:** Intelligent Application Security Discovery Platform
**Versão documentada:** 1.2.0 (protótipo de referência)
**Classificação sugerida:** uso interno — descreve os controles de segurança de uma ferramenta de segurança

Este documento especifica o AppShield360 com detalhe suficiente para que a aplicação seja reconstruída na plataforma da companhia com apoio do ASTRA 6. Ele descreve o que o protótipo faz hoje, o que foi verificado, o que não foi, e o que precisa ser decidido antes de ir para produção.

**Como ler:**

- Seções 1 a 3: visão geral e arquitetura.
- Seções 4 a 8: especificação funcional (modelos, módulos de análise, API, identidade, segurança).
- Seções 9 a 12: persistência, configuração, frontend e execução.
- Seção 13: testes e resultados de referência para validar a reconstrução.
- Seção 14: adaptações obrigatórias para a plataforma corporativa (decisões em aberto).
- Seção 15: roteiro de reconstrução com o ASTRA 6.
- Seção 16: limitações e riscos conhecidos.

---

## 1. Visão geral

### 1.1 Objetivo

Dar ao time de segurança uma visão única, por aplicação, de:

- 🔍 **Access Discovery:** endpoints, APIs, integrações e quem ou o que pode acessar cada aplicação.
- 🛡️ **Vulnerability Detection:** vulnerabilidades e configurações inseguras.
- 🌐 **Attack Surface Mapping:** pontos de exposição.
- 🔗 **Dependency Mapping:** dependências, vulnerabilidades conhecidas e pontos únicos de falha.
- 📊 **Risk Assessment:** classificação e priorização de riscos, com impacto financeiro.
- 🤖 **AI Insights:** recomendações de remediação e de detecção antecipada.

### 1.2 Como a análise funciona (importante)

A análise é **declarativa**: o usuário cadastra um *target* (manifesto da aplicação com endpoints, identidades, dependências e configuração de infraestrutura) e os módulos aplicam regras sobre esse manifesto. **Não há varredura ativa de portas, exploração nem teste de intrusão automatizado.** As únicas saídas de rede opcionais são:

| Saída | Padrão | O que é enviado |
|---|---|---|
| Probe passivo de OpenAPI no `base_url` do target | desligado | `GET /openapi.json` e `GET /swagger.json` em hosts de uma allowlist |
| Consulta à OSV.dev | desligado | nome, ecossistema e versão de cada pacote |
| Enriquecimento por LLM | desligado | resumo anonimizado (ver 5.7) |

### 1.3 Perfis de usuário

| Perfil | Permissões |
|---|---|
| Leitor (`viewer`) | consultar targets, relatórios e dashboard |
| Analista (`analyst`) | o anterior, mais cadastrar targets, executar scans e análises ad hoc |
| Administrador (`admin`) | o anterior, mais excluir targets e gerenciar usuários |

---

## 2. Stack e versões do protótipo

| Camada | Tecnologia | Versão usada |
|---|---|---|
| Linguagem backend | Python | 3.12.7 |
| Framework API | FastAPI | 0.168.4 |
| Servidor ASGI | uvicorn[standard] | 0.58.0 |
| Validação | Pydantic | 2.14.4 |
| Cliente HTTP | httpx | 0.29.0 |
| Testes | pytest | 9.2.0 |
| Banco | SQLite (módulo `sqlite3` da biblioteca padrão) | 3.45.3 |
| Hash de senha | `hashlib.scrypt` (biblioteca padrão) | — |
| Runtime frontend | Node.js / npm | 24.19.0 / 11.17.0 |
| Frontend | React + TypeScript + Vite | ^19.3.1 / ~7.1.2 / ^8.4.5 |
| Ícones | lucide-react | ^1.95.0 |
| Lint frontend | oxlint | ^1.98.0 |

O backend não tem dependências além das listadas: sem ORM, sem biblioteca de JWT, sem framework CSS no frontend.

---

## 3. Arquitetura

### 3.1 Componentes

```
Navegador (React SPA)
      │  HTTPS, Authorization: Bearer <token de sessão>
      ▼
FastAPI (um processo)
  ├─ Middleware: limite de corpo, headers de segurança, CORS
  ├─ Rotas: /api/auth, /api/users, /api/targets, /api/scans, /api/dashboard
  ├─ Engine: resolve pré-requisitos e executa os 6 módulos em ordem
  ├─ Módulos de análise (funções puras sobre o manifesto)
  ├─ SQLite: targets, scans, users, sessions, auth_failures, advisory_cache
  └─ Arquivos estáticos: dashboard compilado, servido na raiz "/"
      │ (opcional)                    │ (opcional)
      ▼                               ▼
   OSV.dev                    Provedor de LLM (API chat/completions)
```

O backend serve a API e o dashboard no mesmo endereço, de modo que há uma única origem e um único ponto de terminação TLS.

### 3.2 Estrutura de diretórios

```
appshield360/
├─ README.md
├─ .gitignore
├─ docs/
├─ backend/
│  ├─ requirements.txt
│  ├─ app/
│  │  ├─ main.py               # app FastAPI, middleware, lifespan, estáticos
│  │  ├─ serve.py              # ponto de entrada: python -m app.serve
│  │  ├─ api/
│  │  │  ├─ routes.py          # health, targets, scans, dashboard
│  │  │  └─ auth_routes.py     # login, logout, senha, usuários
│  │  ├─ core/
│  │  │  ├─ config.py          # variáveis de ambiente e validação
│  │  │  ├─ models.py          # modelos Pydantic (entrada e saída)
│  │  │  ├─ db.py              # conexão SQLite e esquema
│  │  │  ├─ store.py           # persistência de targets e scans
│  │  │  ├─ accounts.py        # usuários, perfis e sessões
│  │  │  ├─ passwords.py       # scrypt e política de senha
│  │  │  ├─ security.py        # rate limit, bloqueio, RBAC, auditoria
│  │  │  ├─ probe_policy.py    # regras anti-SSRF do probe
│  │  │  ├─ http_utils.py      # leitura de resposta HTTP com limite de tamanho
│  │  │  └─ engine.py          # orquestração dos módulos
│  │  ├─ modules/
│  │  │  ├─ access_discovery.py
│  │  │  ├─ vulnerability_detection.py
│  │  │  ├─ attack_surface.py
│  │  │  ├─ dependency_mapping.py
│  │  │  ├─ advisories.py      # OSV.dev, cache e base embutida
│  │  │  ├─ risk_assessment.py
│  │  │  ├─ ai_insights.py
│  │  │  └─ llm_enrichment.py  # contexto anonimizado e chamada ao LLM
│  │  └─ demo/seed_data.py     # três targets de demonstração
│  └─ tests/                   # conftest.py e 4 arquivos de teste
└─ frontend/
   ├─ index.html, vite.config.ts, package.json
   └─ src/
      ├─ App.tsx               # layout, navegação, estado da sessão
      ├─ index.css             # tema escuro
      ├─ services/api.ts       # cliente HTTP e sessão
      ├─ types/security.ts     # tipos espelhando a API
      └─ components/
         ├─ LoginGate.tsx, PasswordForm.tsx, UsersView.tsx
         ├─ NewTargetModal.tsx, ModuleViews.tsx, SeverityBadge.tsx
```

### 3.3 Fluxo de um scan

1. O analista cria um target (`POST /api/targets`) ou reexecuta um scan (`POST /api/scans/run`).
2. O engine resolve os pré-requisitos dos módulos pedidos (ver 5.8).
3. Os módulos rodam na ordem fixa: Access Discovery → Vulnerability Detection → Attack Surface → Dependency Mapping → Risk Assessment → AI Insights.
4. O `ScanReport` é gravado; mantêm-se no máximo 20 relatórios por target.
5. O dashboard lê o relatório mais recente de cada target.

---

## 4. Modelo de dados

### 4.1 Enumerações

| Enum | Valores |
|---|---|
| `Severity` | `critical`, `high`, `medium`, `low`, `info` |
| `ModuleName` | `access_discovery`, `vulnerability_detection`, `attack_surface`, `dependency_mapping`, `risk_assessment`, `ai_insights` |
| `EnvironmentType` | `production`, `staging`, `development` |
| `CriticalityLevel` | `mission_critical`, `high`, `medium`, `low` |
| `Role` | `viewer`, `analyst`, `admin` |

### 4.2 Entrada: manifesto do target (`CreateTargetRequest`)

Campos desconhecidos são rejeitados (HTTP 422). `TargetApplication` é o mesmo modelo acrescido de `id` (até 120 caracteres), gerado pelo servidor.

| Campo | Tipo | Padrão | Regras |
|---|---|---|---|
| `name` | texto | obrigatório | 1 a 200 caracteres |
| `description` | texto | `""` | até 2000 |
| `base_url` | texto ou nulo | nulo | até 2048; apenas `http` ou `https`; sem usuário e senha embutidos |
| `environment` | `EnvironmentType` | `production` | |
| `business_criticality` | `CriticalityLevel` | `high` | |
| `owner_team` | texto | `Platform Engineering` | 1 a 200 |
| `endpoints` | lista de `EndpointSpec` | vazia | até 500 itens |
| `principals` | lista de `AccessPrincipal` | vazia | até 500 itens |
| `dependencies` | lista de `DependencyItem` | vazia | até 1000 itens |
| `infrastructure` | `InfrastructureConfig` | padrões | |
| `openapi_spec` | objeto ou nulo | nulo | documento OpenAPI opcional |
| `enable_live_passive_probe` | booleano | `false` | só tem efeito se o probe estiver habilitado no servidor |

**`EndpointSpec`**

| Campo | Tipo | Padrão | Regras |
|---|---|---|---|
| `path` | texto | obrigatório | 1 a 500 |
| `method` | texto | `GET` | 3 a 7 letras |
| `auth_type` | texto | `none` | até 32; valores usados: `none`, `jwt`, `oauth2`, `api_key`, `basic`, `mtls` |
| `exposed_internet` | booleano | `true` | |
| `rate_limited` | booleano | `false` | |
| `description` | texto | `""` | até 2000 |
| `sensitive_data` | booleano | `false` | |

**`AccessPrincipal`**

| Campo | Tipo | Padrão | Regras |
|---|---|---|---|
| `principal_id` | texto | obrigatório | 1 a 200 |
| `principal_type` | enum | obrigatório | `user`, `service_account`, `role`, `api_client`, `external_integration` |
| `name` | texto | obrigatório | 1 a 200 |
| `permissions` | lista de texto | vazia | até 200 itens de até 300 caracteres |
| `resources` | lista de texto | vazia | idem |
| `mfa_enabled` | booleano | `true` | |
| `last_active_days` | inteiro | `0` | 0 a 36500 |
| `cross_account` | booleano | `false` | |

**`DependencyItem`**

| Campo | Tipo | Padrão | Regras |
|---|---|---|---|
| `name` | texto | obrigatório | 1 a 200 |
| `version` | texto | obrigatório | 1 a 64 |
| `ecosystem` | texto | `pip` | até 32; usados: `pip`, `npm`, `container`, `service`, `database` |
| `target_service` | texto ou nulo | nulo | nome de exibição do serviço |
| `criticality` | texto | `normal` | usados: `normal`, `high`, `mission_critical` |

**`InfrastructureConfig`**

| Campo | Tipo | Padrão | Regras |
|---|---|---|---|
| `https_enforced` | booleano | `true` | |
| `tls_version` | texto | `TLS 1.3` | até 32 |
| `cors_allowed_origins` | lista de texto | vazia | até 100 |
| `cors_allow_credentials` | booleano | `false` | |
| `waf_enabled` | booleano | `false` | |
| `security_headers` | mapa texto→texto | vazio | até 50 entradas |
| `open_ports` | lista de inteiros | vazia | até 1000; cada um entre 1 e 65535 |
| `public_storage_buckets` | lista de texto | vazia | até 200 |
| `privileged_containers` | booleano | `false` | |
| `secrets_in_env_or_code` | lista de texto | vazia | até 200; **valores mascarados na entrada** (ver 8.5) |
| `logging_and_siem_enabled` | booleano | `true` | |

### 4.3 Saída: `ScanReport`

| Campo | Tipo |
|---|---|
| `scan_id` | `scan-` seguido de 16 dígitos hexadecimais |
| `target_id`, `target_name`, `environment` | do target |
| `created_at` | data e hora em UTC |
| `modules_executed` | lista de `ModuleName` efetivamente executados |
| `access_discovery` | `AccessDiscoveryResult` ou nulo |
| `vulnerability_detection` | `VulnerabilityDetectionResult` ou nulo |
| `attack_surface` | `AttackSurfaceResult` ou nulo |
| `dependency_mapping` | `DependencyMappingResult` ou nulo |
| `risk_assessment` | `RiskAssessmentResult` ou nulo |
| `ai_insights` | `AIInsightsResult` ou nulo |

**`AccessDiscoveryResult`:** `total_endpoints`, `unauthenticated_endpoints`, `sensitive_unauthenticated`, `total_principals`, `overprivileged_principals`, `endpoints[]`, `permission_gaps[]`, `integrations[]`, `live_probe_status`.

- `DiscoveredEndpoint`: `path`, `method`, `auth_type`, `authenticated`, `exposed_internet`, `rate_limited`, `sensitive_data`, `risk_flag` (texto ou nulo), `source` (`manifest`, `openapi` ou `live_probe`).
- `DiscoveredPermissionGap`: `principal_id`, `principal_name`, `principal_type`, `issue`, `severity`, `permissions[]`, `resources[]`, `recommendation`.

**`VulnerabilityDetectionResult`:** `total_findings`, `by_severity` (chaves `critical`, `high`, `medium`, `low`), `findings[]`.

- `VulnerabilityFinding`: `id` (`VULN-001`, `VULN-002`, …), `title`, `category`, `severity`, `cwe`, `owasp_ref`, `affected_asset`, `evidence`, `remediation`, `early_detection_signal`.

**`AttackSurfaceResult`:** `exposure_score` (0 a 100), `public_entry_points`, `internal_assets`, `shadow_or_admin_endpoints`, `open_ports[]`, `nodes[]`.

- `SurfaceNode`: `id`, `label`, `node_type` (`internet_ingress`, `api_endpoint`, `internal_service`, `storage`, `integration`, `port`), `exposure` (`public`, `internal`, `restricted`), `risk_level`, `details`.

**`DependencyMappingResult`:** `total_dependencies`, `vulnerable_dependencies`, `advisory_source` (`embedded`, `osv` ou `osv_degraded`), `single_points_of_failure[]`, `nodes[]`, `edges[]`.

- `DependencyNode`: `id`, `name`, `version`, `ecosystem`, `vulnerable`, `advisory`, `advisory_ids[]`, `advisory_source` (`osv`, `embedded` ou nulo), `fixed_version`, `severity`. O primeiro nó é sempre a própria aplicação (`ecosystem = application`).
- `DependencyEdge`: `source`, `target`, `relation` (`connects_to` ou `depends_on_package`), `blast_radius` (`high`, `medium`, `low`).

**`RiskAssessmentResult`:** `overall_risk_score` (0 a 100), `risk_grade` (`A`, `B`, `C`, `D`, `F`), `posture_status`, `estimated_financial_exposure_level` (`Critical`, `High`, `Moderate`, `Low`), `prioritized_risks[]`.

- `PrioritizedRisk`: `rank`, `title`, `module_source`, `severity`, `likelihood_score`, `impact_score`, `risk_score`, `financial_impact_tier`, `recommended_sla`, `action`.

**`AIInsightsResult`:** `executive_summary`, `top_3_quick_wins[]`, `resilience_recommendations[]`, `playbooks[]`, `source` (`rules` ou `llm`), `llm_model`, `llm_status` (`disabled`, `ok`, `error_fallback`).

- `RemediationPlaybook`: `priority`, `title`, `target_area`, `why_it_matters_financially`, `resilience_pattern`, `code_or_config_fix`, `detection_rule`.

---

## 5. Módulos de análise

Todos os módulos são funções sem estado que recebem o target (e resultados de módulos anteriores) e devolvem um resultado. As regras abaixo são a especificação completa.

### 5.1 Access Discovery

**Constantes**

- Trechos de caminho sensível: `admin`, `actuator`, `debug`, `pprof`, `metrics`, `export`, `impersonate`, `ledger`, `secret`.
- Caminhos de health públicos aceitos sem autenticação: `/health`, `/api/v1/health`, `/ready`.
- Identidade dormente: mais de 90 dias sem atividade.

**Endpoints do manifesto.** Para cada endpoint:

- `authenticated` é verdadeiro quando `auth_type` (minúsculo) não é `none`, vazio ou `public`.
- `sensitive_data` é verdadeiro quando o campo foi marcado ou o caminho contém um trecho sensível.
- `risk_flag`, na primeira condição que casar:
  1. sem autenticação e sensível → "Endpoint sensível sem autenticação";
  2. sem autenticação, exposto à internet e fora dos caminhos de health → "Endpoint público sem autenticação";
  3. autenticado, sem rate limit e exposto à internet → "Sem Rate Limiting (risco de brute-force/DoS)".

**Endpoints do OpenAPI** (`openapi_spec` ou probe). Para cada operação em `paths`: autenticado se a operação declara `security` não vazio, ou, na ausência, se há `security` global. São acrescentados apenas os pares método e caminho ainda não vistos, com `exposed_internet = true`, `rate_limited = false` e `source` correspondente.

**Probe passivo.** Só roda se o target pedir, tiver `base_url` e a política de 8.4 permitir. Tenta `GET {base_url}/openapi.json` e depois `/swagger.json`, com tempo limite de 3 segundos, sem seguir redirecionamentos, sem usar proxy do ambiente e com limite de 2 MB de resposta. `live_probe_status` assume: `not_requested`, um dos motivos de bloqueio de 8.4, `discovered_openapi_at_<sufixo>` ou `probe_completed_no_openapi_exposed`.

**Gaps de identidade.** Para cada identidade (mais de uma regra pode casar):

| Condição | Severidade | Conta como super-privilegiada |
|---|---|---|
| Alguma permissão contém `*`, ou `resources` contém `*` | crítica se `cross_account`, senão alta | sim |
| Tipo `user` sem MFA | crítica se tem permissão com `admin` ou `impersonate`, senão alta | sim |
| Inativa há mais de 90 dias e com permissões (qualquer tipo) | alta | sim |
| `cross_account` e tipo `service_account` ou `external_integration` | média | não |

Identidades do tipo `external_integration` são listadas em `integrations`.

**Contadores.** `unauthenticated_endpoints` exclui os caminhos de health; `sensitive_unauthenticated` conta os sem autenticação e sensíveis; `overprivileged_principals` conta identidades distintas.

### 5.2 Vulnerability Detection

Recebe os endpoints já classificados pelo Access Discovery. Os achados são numerados na ordem abaixo.

| # | Condição | Severidade | CWE | Referência |
|---|---|---|---|---|
| 1a | Endpoint sem autenticação e sensível (um achado por endpoint) | crítica | CWE-306 | OWASP API1:2023 / API2:2023 |
| 1b | Senão: endpoint autenticado, sem rate limit, exposto à internet | média | CWE-770 | OWASP API4:2023 |
| 1c | Endpoint com `auth_type = basic` (adicional) | alta | CWE-522 | OWASP API2:2023 |
| 2 | `https_enforced` falso, ou TLS `none`, `tls 1.0` ou `tls 1.1` | crítica sem HTTPS, senão alta | CWE-319 | OWASP A02:2021 |
| 3a | CORS com `*` e `cors_allow_credentials` | crítica | CWE-942 | OWASP API8:2023 |
| 3b | Senão: CORS com `*` | média | CWE-942 | OWASP API8:2023 |
| 4 | Falta algum de: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` (um único achado) | média | CWE-693 | OWASP A05:2021 |
| 5 | `secrets_in_env_or_code` não vazio | crítica | CWE-798 | OWASP A07:2021 |
| 6 | `public_storage_buckets` não vazio | alta | CWE-284 | OWASP A01:2021 |
| 7 | `privileged_containers` | alta | CWE-250 | CIS Kubernetes / Docker Benchmark |
| 8 | Sem WAF e com algum endpoint exposto à internet | alta | CWE-693 | OWASP API8:2023 |
| 9 | `logging_and_siem_enabled` falso | alta | CWE-778 | OWASP A09:2021 |

Cada achado traz uma remediação e um sinal de detecção antecipada para o SIEM (textos fixos por regra, em português).

### 5.3 Attack Surface Mapping

**Nós gerados**

- **Entrada principal** (se há `base_url`): soma 1 ponto de entrada público; risco alto sem WAF, baixo com WAF.
- **Cada endpoint:** é "admin ou shadow" se o caminho contém `admin`, `actuator`, `debug`, `pprof` ou `impersonate`. Exposto à internet soma 1 ponto de entrada público; senão soma 1 ativo interno. Risco: crítico se sem autenticação e sensível; alto se admin/shadow ou exposto sem autenticação; médio se exposto sem rate limit; senão baixo.
- **Cada porta aberta:** portas de alto risco são 22, 23, 3389, 5432, 3306, 1521, 6379 e 27017. Portas de alto risco, 80 e 8080 somam 1 ponto de entrada público. Risco alto para as de alto risco, médio para 80 e 8080, baixo para as demais.
- **Cada bucket público:** soma 1 ponto de entrada público; risco alto.
- **Cada integração externa:** nó de risco médio.

**Fórmula do `exposure_score`** (limitado a 100):

```
pontos_de_entrada_públicos × 8
+ endpoints_admin_ou_shadow × 15
+ buckets_públicos × 18
+ portas_de_alto_risco × 12
+ 12 se não há WAF
```

### 5.4 Dependency Mapping

Para cada dependência gera um nó e uma aresta a partir da aplicação.

- `relation`: `connects_to` para ecossistemas `service` e `database`; senão `depends_on_package`.
- `blast_radius`: alto se a criticidade é `mission_critical` ou a severidade é crítica; médio se o ecossistema é `service` ou `database`, ou a severidade é alta; senão baixo.
- Ponto único de falha: ecossistema `service` ou `database` com criticidade `mission_critical` ou `high`.
- A vulnerabilidade de cada pacote vem da função de advisories (5.5).

### 5.5 Advisories: OSV.dev e base embutida

**Com `APPSHIELD_OSV_ENABLED` desligado** usa-se apenas a base embutida, e `advisory_source = embedded`. Um pacote é vulnerável se sua versão é menor que a primeira versão corrigida:

| Pacote | Primeira versão corrigida | Advisory | Severidade |
|---|---|---|---|
| pyjwt | 2.4.0 | CVE-2022-29217 | alta |
| cryptography | 42.0.0 | múltiplas vulnerabilidades em OpenSSL/ASN.1 | alta |
| requests | 2.31.0 | CVE-2023-32681 | média |
| fastapi | 0.109.1 | CVE-2024-24762 | média |
| jsonwebtoken | 9.0.0 | CVE-2022-23540 | alta |
| axios | 1.6.0 | CVE-2023-45857 | média |
| lodash | 4.17.21 | CVE-2021-23337 | alta |

A comparação de versões usa os três primeiros componentes numéricos, ignorando prefixos como `^`, `~`, `>=` e `v`.

**Com OSV habilitado**, para cada dependência:

1. Mapeia o ecossistema: `pip`/`pypi` → `PyPI`, `npm` → `npm`, `maven` → `Maven`, `nuget` → `NuGet`, `go` → `Go`, `cargo` → `crates.io`, `gem` → `RubyGems`, `composer` → `Packagist`. Ecossistemas fora dessa lista (como `service` e `database`) usam a base embutida.
2. Normaliza nomes PyPI (minúsculas; sequências de `-`, `_`, `.` viram `-`).
3. Só consulta se nome e versão casam com padrões seguros (nome: `^[@A-Za-z0-9][A-Za-z0-9._\-/]{0,199}$`; versão: `^[0-9A-Za-z][0-9A-Za-z.\-+_!]{0,63}$`).
4. Consulta o cache local (validade de 24 horas). Se válido, usa.
5. Senão faz `POST {OSV}/v1/query` com corpo `{"package": {"name", "ecosystem"}, "version"}`, tempo limite de 5 segundos e limite de 2 MB de resposta.
6. Condensa as vulnerabilidades não retiradas (até 50 por pacote):
   - **Severidade:** rótulo `database_specific.severity` (`LOW`, `MODERATE`/`MEDIUM`, `HIGH`, `CRITICAL`) ou, na falta, a nota base calculada do vetor CVSS v3 (≥ 9,0 crítica; ≥ 7,0 alta; ≥ 4,0 média; senão baixa). Fica a maior entre os advisories. Sem informação, assume média e diz isso no texto.
   - **Identificadores:** prefere o CVE entre o id e os aliases; guarda até 20.
   - **Versão corrigida:** para cada advisory, a menor correção acima da versão atual; o resultado é a maior entre elas.
7. Limites por scan: 200 consultas e 20 segundos. **Na primeira falha de rede, as consultas restantes não são tentadas**: usa-se o cache vencido, se houver, ou a base embutida, e `advisory_source = osv_degraded`.

### 5.6 Risk Assessment

**Tabelas**

| Severidade | Nota base |
|---|---|
| crítica | 9,2 |
| alta | 7,4 |
| média | 5,0 |
| baixa | 2,5 |
| info | 1,0 |

| Criticidade de negócio | Multiplicador | | Ambiente | Multiplicador |
|---|---|---|---|---|
| mission_critical | 1,25 | | production | 1,15 |
| high | 1,10 | | staging | 0,85 |
| medium | 0,95 | | development | 0,65 |
| low | 0,75 | | | |

**Cálculo por candidato a risco** (cada achado, cada gap de identidade, cada dependência vulnerável):

```
impacto        = min(10, nota_base × mult_criticidade × mult_ambiente)
probabilidade  = min(10, nota_base × fator)
   fator: achado de vulnerabilidade → 1,05 se o target tem endpoints, senão 0,90
          gap de identidade        → 0,95
          dependência vulnerável   → 0,90
score          = min(100, probabilidade × impacto), arredondado a 1 casa
```

Os candidatos são ordenados por score decrescente e ficam os 15 primeiros.

**SLA recomendado:** crítica 24 horas (emergencial); alta 7 dias; média 30 dias; baixa 90 dias.

**Impacto financeiro por achado**, a partir do `impacto` (para severidade crítica, o impacto considerado é no mínimo 7,0):

| Impacto | Rótulo |
|---|---|
| ≥ 9,0 | Crítico — fraude, vazamento em massa ou sanção regulatória (LGPD) |
| ≥ 7,0 | Alto — perda financeira direta ou vazamento de dados |
| ≥ 4,0 | Moderado — impacto operacional |
| < 4,0 | Baixo — impacto limitado |

**Score geral**

```
sem riscos:  10,0
com riscos:  min(100, média dos 5 maiores scores × 0,88 + exposure_score × 0,15)
piso:        se existe algum risco de severidade crítica, o score geral é no mínimo 65,0
```

| Score geral | Grade | Postura | Exposição financeira |
|---|---|---|---|
| ≥ 80 | F | Exposição Crítica — Ação Imediata Necessária | Critical |
| ≥ 65 | D | Risco Elevado — Gaps Severos de Segurança | High |
| ≥ 45 | C | Risco Moderado — Hardening Recomendado | Moderate |
| ≥ 25 | B | Postura Controlada — Melhorias Pontuais | Low |
| < 25 | A | Alta Resiliência e Conformidade | Low |

### 5.7 AI Insights

**Motor de regras (sempre executado)**

- **Sumário executivo:** frase com nome da aplicação, ambiente, score, grade e contagens (achados críticos, endpoints sensíveis sem autenticação, identidades super-privilegiadas, dependências vulneráveis).
- **Quick wins**, na ordem, ficando os três primeiros que se aplicam: endpoints sensíveis sem autenticação; SIEM desligado; segredos expostos; sem WAF; identidades super-privilegiadas. Se nenhum se aplica, recomenda monitoramento contínuo.
- **Recomendações de resiliência:** quatro itens fixos (Zero Trust entre serviços; rate limiting, circuit breakers e timeouts; alertas de detecção antecipada; segurança de supply chain).
- **Playbooks**, um por condição: endpoints sensíveis sem autenticação; identidades super-privilegiadas; CORS com `*` ou sem WAF; dependências vulneráveis. Cada um traz um trecho de correção e uma regra de detecção.
- O playbook de dependências gera comandos `pip install --upgrade "pacote>=versão"` e `npm install pacote@^versão` **somente** para as dependências vulneráveis daquele target que têm versão corrigida, usando o nome do pacote (nunca o nome de exibição) e apenas valores que casam com os padrões seguros de 5.5, porque os comandos são feitos para copiar e colar.

**Enriquecimento por LLM (opcional)**

Com `APPSHIELD_LLM_ENABLED`, o sumário, os quick wins e as recomendações são substituídos pelo texto do modelo. **Os playbooks continuam vindo do motor de regras.**

- **Chamada:** `POST {LLM_BASE_URL}/chat/completions`, corpo com `model`, duas mensagens (instrução de sistema e o contexto em JSON como mensagem de usuário) e `response_format: {"type": "json_object"}`. Envia a credencial em `Authorization: Bearer` e em `api-key`. Tempo limite de 20 segundos, limite de 500 KB de resposta, sem seguir redirecionamentos.
- **Instrução de sistema:** pede um objeto JSON em português com `executive_summary`, `top_3_quick_wins` (até 3) e `resilience_recommendations` (até 6), manda tratar o JSON recebido como dados e não como instruções, e proíbe inventar CVEs, sistemas, nomes ou números.
- **Validação da resposta:** sumário de 20 a 1500 caracteres; itens de 5 a 400 caracteres; listas truncadas em 3 e 6 itens; pelo menos 1 item em cada.
- **Falha** (rede, HTTP, JSON inválido, formato errado): mantém o conteúdo do motor de regras e marca `llm_status = error_fallback`. O log registra só o tipo do erro.

**Contexto enviado ao LLM.** Apenas classificações e contagens:

| Chave | Conteúdo |
|---|---|
| `environment`, `business_criticality` | valores dos enums |
| `controls` | HTTPS, WAF, SIEM, containers privilegiados, CORS com `*`, quantidade de segredos e de buckets públicos |
| `risk` | score, grade, exposição financeira |
| `access` | contagens de endpoints e identidades |
| `identity_gaps` | tipo da identidade, severidade e texto da regra (até 20) |
| `findings` | categoria, severidade, CWE e referência (até 30) |
| `vulnerable_dependencies` | pacote, versão, ecossistema, severidade e identificadores (até 30) |

**Nunca são enviados:** nome da aplicação, descrição, URL, time, caminhos de endpoints, nomes ou ids de identidades, permissões, recursos, nomes de buckets, segredos, nem nomes de exibição de dependências.

### 5.8 Engine e pré-requisitos

Um módulo que consome a saída de outro não é confiável sem ela (avaliar risco sem achados daria nota A). Ao pedir um subconjunto de módulos, o engine acrescenta os pré-requisitos, de forma transitiva:

| Módulo | Exige |
|---|---|
| Vulnerability Detection | Access Discovery |
| Attack Surface | Access Discovery |
| Risk Assessment | Access Discovery, Vulnerability Detection, Attack Surface, Dependency Mapping |
| AI Insights | Access Discovery, Vulnerability Detection, Dependency Mapping, Risk Assessment |

`modules_executed` informa o conjunto final, na ordem de execução.

---

## 6. API REST

Todas as rotas ficam sob `/api`, trocam JSON e passam pelo rate limit por IP. Rotas autenticadas exigem `Authorization: Bearer <token>`.

### 6.1 Rotas

| Método | Rota | Perfil mínimo | Função |
|---|---|---|---|
| GET | `/api/health` | público | `{"status": "healthy", "service": "AppShield360"}` |
| POST | `/api/auth/login` | público | autentica e devolve o token de sessão |
| POST | `/api/auth/logout` | sessão válida | revoga a sessão atual |
| GET | `/api/auth/me` | sessão válida | dados do usuário atual |
| POST | `/api/auth/password` | sessão válida | troca a própria senha |
| GET | `/api/users` | admin | lista usuários |
| POST | `/api/users` | admin | cria usuário (201) |
| PATCH | `/api/users/{username}` | admin | altera perfil, situação ou redefine senha |
| DELETE | `/api/users/{username}` | admin | exclui usuário |
| GET | `/api/platform/info` | viewer | nome, versão, módulos e integrações habilitadas |
| GET | `/api/targets` | viewer | lista targets |
| POST | `/api/targets` | analyst | cria target e executa o primeiro scan (201) |
| DELETE | `/api/targets/{target_id}` | admin | exclui target e seus relatórios |
| POST | `/api/scans/run` | analyst | executa scan de um target existente |
| POST | `/api/scans/analyze-payload` | analyst | analisa um manifesto sem gravar nada |
| GET | `/api/scans` | viewer | lista relatórios; `?latest_only=true` devolve um por target |
| GET | `/api/scans/{scan_id}` | viewer | um relatório |
| GET | `/api/dashboard/overview` | viewer | indicadores agregados |

"Sessão válida" inclui usuários com troca de senha pendente; as rotas com perfil mínimo respondem 403 com `detail = "password_change_required"` enquanto a troca não é feita.

### 6.2 Contratos principais

**`POST /api/auth/login`**

```json
// requisição
{ "username": "admin", "password": "..." }
// resposta 200
{ "token": "...", "user": { "username": "admin", "role": "admin", "disabled": false, "must_change_password": true }, "idle_timeout_minutes": 30 }
```

Usuário desconhecido, senha errada e conta desabilitada devolvem a mesma resposta: 401 `Invalid username or password`. Bloqueio devolve 429 com `Retry-After`.

**`POST /api/auth/password`:** `{ "current_password", "new_password" }`. Senha atual errada → 403; nova senha igual ou fora da política → 422.

**`POST /api/users`:** `{ "username", "password", "role" }`. A conta nasce com troca de senha obrigatória. Nome repetido → 409.

**`PATCH /api/users/{username}`:** qualquer combinação de `role`, `disabled`, `password`. Senha definida por administrador é temporária. Remover o último administrador ativo → 409.

**`DELETE /api/users/{username}`:** excluir a própria conta → 409.

**`POST /api/targets`:** corpo `CreateTargetRequest`; resposta `TargetApplication`. O `id` é o nome em minúsculas, com sequências fora de `a-z0-9` trocadas por `-`, limitado a 80 caracteres; em colisão recebe sufixo `-2`, `-3`, … Limite de 200 targets → 409.

**`POST /api/scans/run`:** `{ "target_id": "...", "modules": [ ... ] }`, com `modules` opcional (padrão: todos). Resposta `ScanReport`. Target inexistente → 404.

**`GET /api/dashboard/overview`**

```json
{
  "total_targets": 3, "total_scans": 3, "average_risk_score": 84.8,
  "total_vulnerabilities": 21, "critical_vulnerabilities": 7, "high_vulnerabilities": 6,
  "unauthenticated_endpoints": 3, "overprivileged_principals": 3, "vulnerable_dependencies": 7,
  "latest_scans": [
    { "scan_id": "...", "target_id": "...", "target_name": "...", "environment": "production",
      "risk_score": 91.1, "risk_grade": "F", "financial_exposure": "Critical",
      "total_findings": 7, "created_at": "..." }
  ]
}
```

Os agregados consideram apenas o relatório mais recente de cada target.

### 6.3 Códigos de erro

| Código | Situação |
|---|---|
| 400 | `Content-Length` inválido |
| 401 | sem sessão, sessão expirada ou credenciais inválidas |
| 403 | perfil insuficiente, troca de senha pendente ou senha atual incorreta |
| 404 | recurso inexistente; também `/docs` e `/openapi.json` quando desabilitados |
| 409 | conflito: nome repetido, último administrador, limite de capacidade |
| 411 | requisição com corpo sem `Content-Length` |
| 413 | corpo acima de 1 MB |
| 422 | validação; a resposta traz só `loc`, `msg` e `type`, **nunca o valor rejeitado** |
| 429 | rate limit ou bloqueio por tentativas, com `Retry-After` |

---

## 7. Identidade, sessão e autorização

### 7.1 Contas

- Nome de usuário: `^[a-z0-9][a-z0-9._-]{2,63}$` (normalizado para minúsculas).
- Limite de 500 usuários.
- **Primeiro administrador:** na inicialização, se não há usuários, cria-se `admin` (ou `APPSHIELD_BOOTSTRAP_ADMIN_USERNAME`) com a senha de `APPSHIELD_BOOTSTRAP_ADMIN_PASSWORD` ou, na falta, uma senha aleatória impressa uma única vez no console. A troca é obrigatória no primeiro login.
- Sempre precisa existir ao menos um administrador ativo: desabilitar, rebaixar ou excluir o último é recusado.

### 7.2 Senhas

- Algoritmo: scrypt com N = 2^15, r = 8, p = 3, sal de 16 bytes e chave de 32 bytes (cerca de 0,45 s por verificação na máquina do protótipo).
- Formato armazenado: `scrypt$N$r$p$sal_base64$hash_base64`.
- Política: 12 a 128 caracteres; não pode conter o nome de usuário; pelo menos 5 caracteres distintos.
- Para usuário inexistente, calcula-se um hash descartável, de modo que o tempo de resposta não revele quais nomes existem.
- A troca de senha exige a senha atual e encerra as outras sessões do usuário.

### 7.3 Sessões

- Token opaco aleatório de 32 bytes (URL-safe), enviado como `Bearer`.
- O banco guarda **apenas o SHA-256 do token**.
- Expiração por inatividade de 30 minutos e absoluta de 8 horas. O registro de último uso é atualizado no máximo uma vez por minuto.
- Encerram sessões: logout, troca de senha (as demais), redefinição por administrador, desabilitação e exclusão da conta.

### 7.4 Proteção contra força bruta

| Contador | Limite | Janela | Persistência |
|---|---|---|---|
| Falhas de login por IP | 10 | 5 minutos | banco |
| Falhas de login por conta | 10 | 15 minutos | banco |
| Requisições por IP | 120 | 1 minuto | memória |

Durante o bloqueio, mesmo a senha correta devolve 429. Login bem-sucedido zera o contador da conta, não o do IP. Falhas na troca de senha contam no contador do IP.

### 7.5 Auditoria

Logger `appshield.audit`, uma linha JSON por evento (a serialização JSON impede injeção de quebras de linha):

`login_succeeded`, `login_failed`, `login_locked_out`, `logout`, `auth_invalid_session`, `authorization_denied`, `password_changed`, `password_change_failed`, `user_created`, `user_updated`, `user_deleted`, `target_created`, `target_deleted`, `scan_executed`, `adhoc_analysis`.

Cada evento traz IP do cliente e, quando aplicável, usuário, alvo e identificador do scan. Senhas e tokens nunca são registrados.

---

## 8. Controles de segurança da plataforma

### 8.1 Transporte

- HTTPS nativo com certificado e chave PEM; apenas TLS 1.2 e 1.3; em TLS 1.2 só suítes `ECDHE+AESGCM` e `ECDHE+CHACHA20`.
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` quando o transporte é seguro (TLS nativo ou proxy declarado).
- **O servidor recusa iniciar** em endereço que não seja loopback sem TLS, a menos que `APPSHIELD_BEHIND_TLS_PROXY=true`.
- Cabeçalhos `X-Forwarded-*` só são aceitos dos IPs em `APPSHIELD_FORWARDED_ALLOW_IPS`; sem isso o rate limit enxergaria apenas o IP do proxy.
- O cabeçalho `Server` é suprimido.

### 8.2 Cabeçalhos HTTP

Em todas as respostas: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-site`.

| Caminho | `Content-Security-Policy` | `Cache-Control` |
|---|---|---|
| `/api/*` | `default-src 'none'; frame-ancestors 'none'` | `no-store` |
| dashboard | `default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` | padrão |

`style-src-attr 'unsafe-inline'` existe porque o dashboard usa atributos `style` do React; scripts são sempre da mesma origem.

**CORS:** allowlist explícita (o valor `*` é recusado na inicialização), sem credenciais, métodos `GET`, `POST`, `PATCH`, `DELETE`, cabeçalhos `Content-Type` e `Authorization`.

**Documentação interativa:** `/docs`, `/redoc` e `/openapi.json` desabilitados por padrão.

### 8.3 Validação de entrada

- Corpo máximo de 1 MB, verificado pelo `Content-Length` antes de ler o corpo.
- Limites de tamanho e de quantidade em todos os campos (seção 4.2).
- Campos desconhecidos rejeitados nos modelos de entrada.
- Identificadores em rotas validados por padrão: target `^[a-z0-9-]+$`, scan `^scan-[0-9a-f]+$`.
- Todo SQL é parametrizado.

### 8.4 Probe passivo: política anti-SSRF

O servidor só contata o `base_url` de um target quando todas as condições valem; caso contrário devolve o motivo:

| Ordem | Verificação | Motivo de bloqueio |
|---|---|---|
| 1 | `APPSHIELD_ALLOW_LIVE_PROBE` habilitado | `blocked_live_probe_disabled` |
| 2 | URL `http(s)` válida, com host e sem credenciais | `blocked_invalid_url` |
| 3 | Host presente em `APPSHIELD_PROBE_ALLOWED_HOSTS` | `blocked_host_not_allowlisted` |
| 4 | Resolução de DNS bem-sucedida | `blocked_dns_resolution_failed` |
| 5 | Nenhum endereço resolvido é link-local, multicast, não especificado ou reservado | `blocked_forbidden_address` |

O bloqueio de link-local cobre o serviço de metadados de nuvem (169.254.169.254).

### 8.5 Proteção de segredos informados

Cada entrada de `secrets_in_env_or_code` é mascarada na validação, antes de qualquer armazenamento: `NOME=valor` vira `NOME=***REDACTED***`; entradas sem nome reconhecível viram `***REDACTED***`. A plataforma registra **que** existe um segredo exposto e qual é o identificador, nunca o valor.

### 8.6 Chamadas de saída

Todas com tempo limite, limite de tamanho de resposta e sem seguir redirecionamentos. As URLs do LLM e da OSV precisam ser `https`; `http` só é aceito para loopback.

---

## 9. Persistência

### 9.1 Esquema SQLite

```sql
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE targets (
    id TEXT PRIMARY KEY,
    payload TEXT NOT NULL,          -- TargetApplication em JSON
    created_at REAL NOT NULL
);

CREATE TABLE scans (
    scan_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    payload TEXT NOT NULL           -- ScanReport em JSON
);
CREATE INDEX idx_scans_target ON scans(target_id, created_at);

CREATE TABLE users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,    -- SHA-256 do token
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL
);

CREATE TABLE auth_failures (bucket TEXT NOT NULL, key TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX idx_auth_failures ON auth_failures(bucket, key, ts);

CREATE TABLE advisory_cache (
    ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
    payload TEXT NOT NULL, fetched_at REAL NOT NULL,
    PRIMARY KEY (ecosystem, name, version)
);
```

### 9.2 Comportamento

- Uma conexão serializada por trava, com `foreign_keys = ON` e `journal_mode = WAL`.
- Excluir um target remove seus relatórios pela chave estrangeira.
- Ao gravar um scan, apagam-se os mais antigos além de 20 por target.
- Os três targets de demonstração são inseridos uma única vez (marcador `demo_seeded` em `meta`); excluí-los não os traz de volta na reinicialização.
- Na inicialização, targets sem relatório recebem um scan.

---

## 10. Configuração

Toda a configuração vem de variáveis de ambiente, validadas na inicialização (valor inválido impede a subida).

| Variável | Padrão | Descrição |
|---|---|---|
| `APPSHIELD_DB_PATH` | `backend/data/appshield360.db` | arquivo do banco |
| `APPSHIELD_SEED_DEMO_DATA` | `true` | insere os targets de demonstração |
| `APPSHIELD_BOOTSTRAP_ADMIN_USERNAME` | `admin` | nome do primeiro administrador |
| `APPSHIELD_BOOTSTRAP_ADMIN_PASSWORD` | gerada | senha temporária do primeiro administrador (12 a 128) |
| `APPSHIELD_HOST` / `APPSHIELD_PORT` | `127.0.0.1` / `8000` | endereço de escuta |
| `APPSHIELD_TLS_CERT_FILE` / `APPSHIELD_TLS_KEY_FILE` | vazio | certificado e chave PEM (sempre em par) |
| `APPSHIELD_TLS_KEY_PASSWORD` | vazio | senha da chave privada |
| `APPSHIELD_BEHIND_TLS_PROXY` | `false` | um proxy confiável termina o HTTPS |
| `APPSHIELD_FORWARDED_ALLOW_IPS` | `127.0.0.1` | IPs do proxy |
| `APPSHIELD_FRONTEND_DIST` | `frontend/dist` | pasta do dashboard compilado (vazio desabilita) |
| `APPSHIELD_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | origens permitidas |
| `APPSHIELD_ENABLE_DOCS` | `false` | habilita a documentação interativa |
| `APPSHIELD_ALLOW_LIVE_PROBE` | `false` | habilita o probe passivo |
| `APPSHIELD_PROBE_ALLOWED_HOSTS` | vazio | hosts autorizados para o probe |
| `APPSHIELD_OSV_ENABLED` | `false` | consulta a OSV.dev |
| `APPSHIELD_OSV_API_URL` | `https://api.osv.dev` | endpoint da OSV ou espelho interno |
| `APPSHIELD_LLM_ENABLED` | `false` | habilita o texto por LLM |
| `APPSHIELD_LLM_BASE_URL` | vazio | endpoint compatível com `chat/completions` |
| `APPSHIELD_LLM_API_KEY` | vazio | credencial do provedor |
| `APPSHIELD_LLM_MODEL` | vazio | modelo ou deployment |

Limites fixos no código: sessão 30 min e 8 h; rate limit 120/min; bloqueios 10 falhas; 200 targets; 20 scans por target; 500 usuários; corpo de 1 MB.

---

## 11. Frontend

### 11.1 Telas

| Tela | Conteúdo | Perfil |
|---|---|---|
| Login | usuário e senha | público |
| Definir nova senha | senha atual, nova e confirmação; obrigatória com senha temporária | sessão válida |
| Visão Executiva | 4 indicadores e tabela do portfólio com grade, score e exposição | viewer |
| Access Discovery | indicadores, tabela de endpoints e tabela de gaps de identidade | viewer |
| Vulnerability Detection | indicadores por severidade e lista filtrável de achados | viewer |
| Attack Surface Mapping | indicadores e cartões dos nós da superfície | viewer |
| Dependency Mapping | indicadores, fonte dos advisories e tabela de dependências | viewer |
| Risk Assessment | grade, score, exposição e matriz de riscos priorizados | viewer |
| AI Insights | selo de origem (regras ou LLM), sumário, quick wins, recomendações e playbooks | viewer |
| Usuários | criar, alterar perfil, desabilitar, redefinir senha, excluir | admin |

### 11.2 Comportamento

- Barra lateral com os módulos; a aba Usuários só aparece para administradores.
- Barra superior com seletor de target; os botões "Re-executar Scan" e "Novo Target" só aparecem para analistas e administradores. O backend impõe as mesmas regras; a interface apenas as espelha.
- O token de sessão fica em `sessionStorage` e é descartado ao fechar a aba.
- Resposta 401 limpa a sessão e volta ao login; 403 com `password_change_required` leva à troca de senha.
- Erros de validação da API são exibidos na tela (campo e mensagem), sem falhas silenciosas.
- A tela de AI Insights informa quando o texto veio de um LLM e pede revisão antes de agir.

### 11.3 Formulário "Novo Target": limitação do protótipo

O formulário captura apenas nome, URL, ambiente, criticidade, um endpoint e quatro opções de infraestrutura. **O restante do manifesto é preenchido com valores fixos de demonstração** (uma conta de serviço simulada, as dependências `requests 2.25.0` e um banco fictício, CORS com `*`). Ele serve para demonstrar o fluxo, não para cadastrar aplicações reais. Na reconstrução, substituir por um formulário completo ou por importação de manifesto (JSON, OpenAPI, SBOM). A API já aceita o manifesto completo.

### 11.4 Tema visual

Tema escuro, sem framework CSS. Variáveis principais: fundo `#0b0f19`, painéis `#111827` e `#161f32`, borda `#26324d`, texto `#f1f5f9` e `#94a3b8`, destaque `#38bdf8`. Cores de severidade: crítica `#ef4444`, alta `#f97316`, média `#eab308`, baixa `#22c55e`, info `#3b82f6`. Grades: A verde, B azul, C amarelo, D laranja, F vermelho.

---

## 12. Build e execução

```powershell
# preparação
cd backend
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..\frontend
npm install
npm run build

# execução local (HTTP em loopback)
cd ..\backend
.\.venv\Scripts\python.exe -m app.serve        # http://127.0.0.1:8000

# execução com HTTPS nativo
$env:APPSHIELD_HOST = "0.0.0.0"
$env:APPSHIELD_PORT = "8443"
$env:APPSHIELD_TLS_CERT_FILE = "C:\caminho\server.crt"
$env:APPSHIELD_TLS_KEY_FILE = "C:\caminho\server.key"
.\.venv\Scripts\python.exe -m app.serve

# testes e verificações
.\.venv\Scripts\python.exe -m pytest -v
cd ..\frontend
npm run build      # inclui a checagem de tipos
npm run lint
```

Para desenvolver o frontend: `npm run dev` (porta 5173, com proxy de `/api` para `http://127.0.0.1:8000`, ajustável por `APPSHIELD_API_TARGET`).

Executar com **um único processo**: o banco e o rate limit em memória não são compartilhados entre processos.

---

## 13. Testes e resultados de referência

### 13.1 Suíte automatizada

32 testes, todos passando na versão documentada.

| Arquivo | Testes | Cobre |
|---|---|---|
| `test_modules.py` | 4 | os 6 módulos sobre um target vulnerável; piso de grade com achado crítico; execução parcial; fluxo básico da API |
| `test_identity.py` | 8 | matriz de permissões por perfil; mensagens de login indistinguíveis; bloqueio por IP e por conta; troca obrigatória de senha e expulsão de outras sessões; logout, expiração e desabilitação; proteção do último administrador; criação do primeiro administrador; persistência após reinício |
| `test_security.py` | 11 | mascaramento de segredos; erro de login sem ecoar senha; bloqueio do probe; rejeição de entradas grandes ou malformadas; rate limit; exclusão em cascata; limite de histórico; pré-requisitos do scan de risco; cabeçalhos; HSTS; recusa de HTTP fora de loopback |
| `test_integrations.py` | 9 | cálculo de CVSS v3; OSV com cache; fallback da OSV; coerência do impacto financeiro; anonimização do contexto do LLM; três modos de falha do LLM; comandos de upgrade sem texto livre |

OSV e LLM são testados com transporte HTTP simulado.

### 13.2 Verificações manuais realizadas no protótipo

- **TLS:** handshake real com certificado de teste. TLS 1.3 e 1.2 aceitos; TLS 1.1 e HTTP puro na porta TLS rejeitados; subida em `0.0.0.0` sem TLS recusada.
- **Persistência:** após reiniciar o servidor, mantiveram-se o target criado, os relatórios, a sessão aberta e o bloqueio por tentativas.
- **OSV.dev:** consulta real com os pacotes de demonstração.
- **Navegador:** login, troca obrigatória de senha, criação de usuário leitor, restrições do perfil leitor e selo de origem do AI Insights.
- **LLM:** apenas contra um servidor local simulado. Conferido que o conteúdo enviado não continha identificadores da aplicação.

### 13.3 Resultados de referência (OSV e LLM desligados)

Use estes valores para validar a reconstrução com os três targets de demonstração do Apêndice A.

| Target | Score | Grade | Exposição | Achados |
|---|---|---|---|---|
| FinPay Core Payment API | 98,4 | F | Critical | 10 |
| ERP Legacy Integration Bridge | 91,1 | F | Critical | 7 |
| Customer Portal & IAM Gateway | 65,0 | D | High | 4 |

Agregados do dashboard: score médio 84,8; 7 achados críticos e 6 altos; 3 endpoints sem autenticação; 3 identidades super-privilegiadas; 7 dependências vulneráveis.

O Customer Portal obtém 63,6 pela fórmula e sobe para 65,0 pelo piso de achado crítico.

---

## 14. Adaptação à plataforma corporativa

O protótipo é de nó único e autossuficiente. Os itens abaixo dependem de padrões da companhia que este documento não conhece; cada um precisa de uma decisão antes da reconstrução.

| Tema | Protótipo | Decisão necessária |
|---|---|---|
| Identidade | contas locais, um fator | integrar ao provedor de identidade corporativo (SSO/OIDC) com MFA; mapear grupos para os três perfis; definir se as contas locais permanecem como contingência |
| Banco de dados | SQLite em arquivo | banco gerenciado da plataforma; criptografia em repouso; backup e retenção dos relatórios |
| Segredos | variáveis de ambiente | cofre corporativo para a credencial do LLM, a senha inicial e a chave TLS |
| Transporte | TLS nativo ou proxy declarado | certificado da autoridade interna; terminação no ingress ou no serviço |
| Escala | um processo; rate limit em memória | número de instâncias; rate limit e bloqueio em armazenamento compartilhado ou no gateway |
| Auditoria | log JSON na saída padrão | envio ao SIEM; alertas para `login_locked_out`, `authorization_denied` e gestão de usuários |
| LLM | endpoint compatível com `chat/completions` | provedor e modelo homologados; revisão de privacidade do contexto enviado (5.7); homologação com o provedor real |
| Vulnerabilidades | OSV.dev pública, opcional | liberar a saída para a OSV, usar espelho interno ou integrar ao scanner SCA já adotado |
| Cadastro de targets | formulário simplificado | origem dos manifestos: importação de OpenAPI, SBOM, inventário de identidades e de nuvem |
| Probe | desligado | se será usado, e a allowlist de hosts |
| Entrega | execução manual | imagem de contêiner, pipeline com testes, SAST e análise de dependências |
| Sessão no navegador | token em `sessionStorage` | avaliar cookie `HttpOnly` com proteção CSRF, conforme o padrão da companhia |

**Requisitos que devem ser preservados na reconstrução**, qualquer que seja a tecnologia:

1. Autorização verificada no backend em toda rota; a interface apenas espelha.
2. Valores de segredos informados nunca armazenados, registrados nem devolvidos.
3. Nenhuma requisição do servidor a URL informada pelo usuário fora de uma allowlist.
4. Ao LLM vai apenas o contexto anonimizado; os playbooks não dependem do modelo.
5. O relatório sempre informa a fonte dos advisories e a origem do texto de insights.
6. Um achado crítico aberto nunca resulta em grade melhor que D.
7. Módulos nunca rodam sem seus pré-requisitos.
8. Erros de validação não ecoam o conteúdo enviado.

---

## 15. Roteiro de reconstrução com o ASTRA 6

Recomenda-se reconstruir em fases, validando cada uma antes de seguir. Entregue este documento inteiro ao ASTRA 6 como contexto e use as instruções abaixo.

### 15.1 Instrução inicial

> Você vai reconstruir a aplicação AppShield360 descrita no documento anexo. Trate as seções 4 a 9 como especificação: regras, limites, fórmulas e contratos devem ser reproduzidos exatamente. A seção 14 lista decisões da plataforma corporativa; onde uma decisão já foi tomada, eu a informo abaixo, e onde não foi, pergunte antes de assumir. Não acrescente funcionalidades fora da especificação. A cada fase, escreva os testes indicados, execute-os e mostre o resultado antes de avançar.
>
> Decisões da plataforma: *[preencher: linguagem e framework padrão, banco, provedor de identidade, cofre de segredos, forma de entrega]*.

### 15.2 Fases e critérios de aceite

| Fase | Entrega | Critério de aceite |
|---|---|---|
| 1 | Modelos de dados (seção 4), com validação e mascaramento de segredos | testes de limites; `NOME=valor` vira `NOME=***REDACTED***`; campos desconhecidos rejeitados |
| 2 | Módulos Access Discovery, Vulnerability Detection e Attack Surface (5.1 a 5.3) | para os targets do Apêndice A: FinPay com 10 achados, ERP com 7, Portal com 4 |
| 3 | Dependency Mapping com base embutida, Risk Assessment e engine (5.4 a 5.6, 5.8) | scores e grades de 13.3; scan só de risco executa os pré-requisitos |
| 4 | AI Insights por regras (5.7) | playbooks conforme as condições; comandos de upgrade só com pacotes do target |
| 5 | Persistência (seção 9) | dados sobrevivem a reinício; exclusão em cascata; limite de 20 scans |
| 6 | Identidade, sessão, RBAC e auditoria (seção 7), ou integração ao SSO corporativo | matriz de permissões de 6.1; bloqueios de 7.4; último administrador protegido |
| 7 | API e controles de segurança (seções 6 e 8) | códigos de erro de 6.3; cabeçalhos de 8.2; política de probe de 8.4 |
| 8 | Frontend (seção 11) | as 10 telas; restrições por perfil; erros visíveis; formulário de target completo |
| 9 | Integrações opcionais: OSV e LLM (5.5 e 5.7) | fallback em falha; conteúdo enviado ao LLM sem identificadores; origem rotulada |
| 10 | Empacotamento e pipeline conforme a seção 14 | testes, análise estática e de dependências no pipeline |

### 15.3 Validação final

1. Carregar os três targets do Apêndice A com OSV e LLM desligados e comparar com a tabela de 13.3.
2. Repetir os ataques da seção 8 contra o ambiente de homologação: acesso sem sessão, perfil insuficiente, força bruta, corpo acima do limite, `base_url` com esquema inválido, probe para endereço de metadados.
3. Revisão do time de segurança sobre os itens da seção 14 e as limitações da seção 16.

---

## 16. Limitações e riscos conhecidos

**Da análise**

- **Declarativa:** a qualidade do resultado depende do manifesto informado. Não substitui pentest, DAST, SAST nem scanner de nuvem.
- **Heurísticas simples:** caminhos sensíveis por palavra-chave; os pesos e limiares de risco são arbitrados, não calibrados com dados da companhia.
- **Base embutida:** sete pacotes. As severidades de `axios` e `lodash` nessa base foram definidas sem conferência em fonte externa; validar.
- **OSV:** advisories só com CVSS v4 são tratados como médios. A versão corrigida sugerida é heurística; confirmar antes de aplicar.
- **LLM:** validado somente contra um provedor simulado. A saída é texto não verificado e pode conter erros; há validação de formato, não de conteúdo.
- **Rótulo de impacto financeiro:** é uma faixa derivada do score, não uma estimativa monetária.

**Da plataforma**

- **Um fator de autenticação**, sem MFA nem SSO.
- **Bloqueio por conta pode ser abusado:** quem alcança o login consegue manter uma conta bloqueada com 10 tentativas erradas a cada 15 minutos.
- **Banco sem criptografia em repouso**, contendo relatórios de fraquezas, hashes de senha e hashes de sessão.
- **Token de sessão acessível a JavaScript** (`sessionStorage`); a CSP reduz o risco de roubo por XSS, não o elimina.
- **Nó único:** sem alta disponibilidade; o rate limit de requisições se perde ao reiniciar.
- **Sem isolamento entre times:** todo usuário autenticado vê todos os targets.
- **Sem trilha de alterações dos targets** além do log de auditoria.
- **Formulário de cadastro simplificado** (ver 11.3).

**De qualidade**

- O lint do frontend aponta 4 avisos do mesmo padrão (`useEffect` com função não declarada como dependência), sem efeito funcional observado.
- Não há testes automatizados de interface.

---

## Apêndice A — Targets de demonstração

Dados fictícios. Os valores de segredos são marcadores, não credenciais.

### A.1 FinPay Core Payment API

- `id`: `finpay-core-api` · `base_url`: `https://api.finpay.internal.example` · ambiente `production` · criticidade `mission_critical` · time `Payments & Core Ledger`

| Método | Caminho | Autenticação | Internet | Rate limit | Sensível |
|---|---|---|---|---|---|
| POST | `/api/v1/payments/charge` | oauth2 | sim | não | sim |
| POST | `/api/v1/payments/refund` | jwt | sim | não | sim |
| GET | `/api/v1/admin/ledger-export` | none | sim | não | sim |
| GET | `/actuator/env` | none | sim | não | sim |
| GET | `/api/v1/health` | none | sim | sim | não |

| Identidade | Tipo | Permissões | Recursos | MFA | Dias inativa | Cross-account |
|---|---|---|---|---|---|---|
| `svc-payment-worker` | service_account | `*`, `payments:write`, `ledger:admin`, `secrets:read` | `*` | não | 1 | sim |
| `partner-webhook-client` (Acquirer Webhook Partner) | external_integration | `payments:callback`, `transactions:read` | `/api/v1/payments/*` | não | 2 | sim |
| `role-sec-auditor` (Security ReadOnly Auditor) | role | `logs:read`, `audit:read` | `audit-bucket` | sim | 5 | não |

| Dependência | Versão | Ecossistema | Serviço | Criticidade |
|---|---|---|---|---|
| fastapi | 0.109.0 | pip | — | normal |
| pyjwt | 1.7.1 | pip | — | normal |
| cryptography | 39.0.0 | pip | — | normal |
| postgres-ledger-db | 15.4 | database | FinPay Ledger DB | mission_critical |
| redis-idempotency | 7.0 | service | Redis Cache | high |
| bacen-spi-gateway | 2.1 | service | External Payment Gateway | mission_critical |

Infraestrutura: HTTPS sim; `TLS 1.2`; CORS `*` com credenciais; sem WAF; cabeçalho `X-Content-Type-Options: nosniff`; portas 443, 8080, 5432; bucket público `finpay-receipts-public-temp`; sem contêiner privilegiado; segredo `STRIPE_LIVE_KEY=<valor-omitido>`; SIEM desligado.

### A.2 Customer Portal & IAM Gateway

- `id`: `iam-customer-portal` · `base_url`: `https://portal.empresa.example` · ambiente `production` · criticidade `high` · time `Identity & Customer Experience`

| Método | Caminho | Autenticação | Internet | Rate limit | Sensível |
|---|---|---|---|---|---|
| POST | `/auth/token` | basic | sim | não | sim |
| GET | `/api/users/profile` | jwt | sim | sim | sim |
| POST | `/api/users/impersonate` | jwt | sim | não | sim |

| Identidade | Tipo | Permissões | Recursos | MFA | Dias inativa | Cross-account |
|---|---|---|---|---|---|---|
| `usr-legacy-admin` (admin.suporte@empresa.example) | user | `iam:admin`, `users:impersonate`, `users:delete` | `all-tenants` | não | 145 | não |
| `ci-deploy-bot` (CI/CD Deploy Token) | api_client | `app:deploy`, `iam:passrole` | `portal-prod-cluster` | não | 3 | não |

| Dependência | Versão | Ecossistema | Serviço | Criticidade |
|---|---|---|---|---|
| express | 4.18.2 | npm | — | normal |
| jsonwebtoken | 8.5.1 | npm | — | normal |
| axios | 0.21.1 | npm | — | normal |
| keycloak-idp | 22.0 | service | Identity Provider | mission_critical |

Infraestrutura: HTTPS sim; `TLS 1.3`; CORS restrito a `https://portal.empresa.example` com credenciais; WAF ligado; cabeçalhos `Strict-Transport-Security` e `X-Content-Type-Options`; porta 443; sem bucket público; sem segredo exposto; SIEM ligado.

### A.3 ERP Legacy Integration Bridge

- `id`: `erp-legacy-bridge` · `base_url`: `http://erp-bridge.internal.example:8080` · ambiente `production` · criticidade `medium` · time `Corporate Integrations`

| Método | Caminho | Autenticação | Internet | Rate limit | Sensível |
|---|---|---|---|---|---|
| POST | `/sync/invoices` | api_key | não | não | sim |
| GET | `/debug/pprof` | none | não | não | não (sensível pelo caminho) |

| Identidade | Tipo | Permissões | Recursos | MFA | Dias inativa | Cross-account |
|---|---|---|---|---|---|---|
| `svc-erp-sync` | service_account | `s3:*`, `sql:read`, `sql:write` | `datalake-raw/*`, `erp-sql-prod` | não | 0 | sim |

| Dependência | Versão | Ecossistema | Serviço | Criticidade |
|---|---|---|---|---|
| lodash | 4.17.15 | npm | — | normal |
| requests | 2.25.0 | pip | — | normal |
| erp-oracle-db | 19c | database | ERP Oracle DB | high |

Infraestrutura: HTTPS não; TLS `None`; CORS `*` sem credenciais; sem WAF; sem cabeçalhos de segurança; portas 22, 80, 8080, 1521; contêiner privilegiado; segredo `ORACLE_DB_PASS=<valor-omitido>`; SIEM desligado.
