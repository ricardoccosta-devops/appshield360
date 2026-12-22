# AppShield360

**Tagline:** *Discover. Analyze. Protect.*  
**Descrição:** *Intelligent Application Security Discovery Platform*

Plataforma modularizada de descoberta de superfície de ataque, avaliação de segurança de APIs, acessos/permissões, dependências e gestão de risco, com recomendações de remediação e detecção antecipada.

## Arquitetura Modular

### Backend ([backend/](backend/)) — Python 3.12 + FastAPI + SQLite
- **Engine orquestrador:** [engine.py](backend/app/core/engine.py)
- **Módulos independentes ([modules/](backend/app/modules/)):**
  1. **🔍 Access Discovery** (`access_discovery.py`): descoberta de APIs/endpoints (manifesto, OpenAPI ou probe passivo), autenticação, rate limiting e auditoria de acessos IAM/RBAC (wildcards `*`, ausência de MFA, identidades dormentes e acessos cross-account).
  2. **🛡️ Vulnerability Detection** (`vulnerability_detection.py`): endpoints sensíveis sem autenticação, falhas de TLS/HTTPS, CORS inseguro, ausência de headers de segurança, segredos expostos, containers privilegiados, buckets públicos, ausência de WAF e gaps de telemetria SIEM.
  3. **🌐 Attack Surface Mapping** (`attack_surface.py`): pontos de entrada públicos, rotas administrativas/shadow, portas abertas e `exposure_score`.
  4. **🔗 Dependency Mapping** (`dependency_mapping.py` + `advisories.py`): dependências de pacotes/serviços/bancos, vulnerabilidades conhecidas, blast radius e Single Points of Failure. Com `APPSHIELD_OSV_ENABLED=true` as vulnerabilidades vêm da [OSV.dev](https://osv.dev) (PyPI, npm, Maven, NuGet, Go, crates.io, RubyGems, Packagist) com cache local; sem isso, de uma lista embutida de sete pacotes. O relatório informa qual fonte foi usada.
  5. **📊 Risk Assessment** (`risk_assessment.py`): Likelihood × Impacto × Criticidade de Negócio, Risk Score (0–100), Grade (A–F) e impacto financeiro por achado, derivado do mesmo score de impacto que alimenta a exposição geral.
  6. **🤖 AI Insights** (`ai_insights.py` + `llm_enrichment.py`): sumário executivo, quick wins, recomendações de resiliência e playbooks com correções e regras de detecção. Por padrão o conteúdo é **determinístico (motor de regras)**. Com `APPSHIELD_LLM_ENABLED=true`, o sumário, os quick wins e as recomendações passam a ser escritos por um LLM a partir de um **resumo anonimizado**; os playbooks continuam vindo do motor de regras. A tela indica a origem de cada relatório.

### Frontend ([frontend/](frontend/)) — React + Vite + TypeScript
- Dashboard com login por usuário e senha, Visão Executiva, 6 visões modulares, cadastro de targets e administração de usuários (perfil administrador).

## Como Executar

### Preparação (uma vez)
```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..\frontend
npm install
npm run build
```

### Execução
```powershell
cd backend
.\.venv\Scripts\python.exe -m app.serve
```
- O backend serve a API e o dashboard compilado em `http://127.0.0.1:8000`.
- **Primeiro acesso:** na execução que cria o banco, o console exibe o usuário `admin` e uma senha temporária. Ela só aparece uma vez e precisa ser trocada no primeiro login. Para definir a senha inicial por conta própria, use `APPSHIELD_BOOTSTRAP_ADMIN_PASSWORD`.
- Testes: `.\.venv\Scripts\python.exe -m pytest -v`

### HTTPS nativo
```powershell
$env:APPSHIELD_HOST = "0.0.0.0"
$env:APPSHIELD_PORT = "8443"
$env:APPSHIELD_TLS_CERT_FILE = "C:\caminho\server.crt"
$env:APPSHIELD_TLS_KEY_FILE = "C:\caminho\server.key"
.\.venv\Scripts\python.exe -m app.serve
```
- TLS 1.2 e 1.3 apenas, suítes com forward secrecy, HSTS em todas as respostas.
- O servidor **recusa iniciar** em endereço que não seja loopback sem TLS. Se um reverse proxy confiável terminar o HTTPS, declare `APPSHIELD_BEHIND_TLS_PROXY=true` e `APPSHIELD_FORWARDED_ALLOW_IPS=<ip-do-proxy>`.
- Certificado de teste (não use em produção):
  `openssl req -x509 -newkey rsa:2048 -nodes -keyout server.key -out server.crt -days 30 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"`

### Desenvolvimento do frontend
```powershell
cd frontend
npm run dev
```
- Dashboard em `http://localhost:5173`, com proxy de `/api` para `http://127.0.0.1:8000` (altere com `APPSHIELD_API_TARGET`).

## Usuários e Perfis

| Perfil | Pode |
| --- | --- |
| Leitor (`viewer`) | Consultar targets, relatórios e dashboard |
| Analista (`analyst`) | O anterior + cadastrar targets, executar scans e análises ad hoc |
| Administrador (`admin`) | O anterior + excluir targets e gerenciar usuários |

- Senhas com scrypt (N=2^15, r=8, p=3), mínimo de 12 caracteres.
- Sessões com expiração por inatividade (30 min) e absoluta (8 h); apenas o hash do token fica no banco.
- Senha definida por um administrador é temporária: o dono da conta precisa trocá-la antes de usar a plataforma.
- Trocar a senha, desabilitar ou excluir a conta encerra as demais sessões do usuário.
- Sempre precisa existir ao menos um administrador ativo.

## Segurança da Plataforma

Os relatórios do AppShield360 descrevem as fraquezas das aplicações da empresa, portanto a própria plataforma é um alvo de alto valor.

| Controle | Implementação |
| --- | --- |
| Autenticação e autorização | Contas individuais, sessão `Bearer` e RBAC por rota — [accounts.py](backend/app/core/accounts.py), [security.py](backend/app/core/security.py) |
| Anti brute-force | Bloqueio por IP (10 falhas em 5 min) e por conta (10 falhas em 15 min), persistido no banco |
| Rate limiting | 120 requisições/minuto por IP |
| Transporte | TLS nativo, HSTS e recusa de HTTP fora de loopback — [serve.py](backend/app/serve.py) |
| Anti-SSRF | Probe ativo desabilitado por padrão; quando habilitado exige allowlist de hosts e bloqueia endereços link-local/metadata — [probe_policy.py](backend/app/core/probe_policy.py) |
| Proteção de segredos | Valores em `secrets_in_env_or_code` são mascarados na entrada: nunca são armazenados, logados nem devolvidos |
| Validação de entrada | Limites em todos os campos, `base_url` restrita a `http(s)` sem credenciais, corpo máximo de 1 MB, campos desconhecidos rejeitados |
| Hardening HTTP | CSP distinta para API e dashboard, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Cache-Control: no-store` na API, CORS com allowlist, Swagger desabilitado por padrão |
| Trilha de auditoria | Logger `appshield.audit` (JSON) com usuário e IP: logins, bloqueios, acessos negados, gestão de usuários, targets e scans |
| Persistência | SQLite em `backend/data/appshield360.db`; máximo de 200 targets e 20 scans por target; remover um target remove seus relatórios |

### Dados enviados a serviços externos (somente quando habilitado)

| Integração | O que sai do ambiente |
| --- | --- |
| OSV.dev (`APPSHIELD_OSV_ENABLED`) | Nome, ecossistema e versão de cada pacote analisado |
| LLM (`APPSHIELD_LLM_ENABLED`) | Ambiente, criticidade, contagens, categorias/CWE dos achados, tipos de gaps de identidade e pacotes vulneráveis. **Não** são enviados nome da aplicação, URLs, time, caminhos de endpoints, nomes de identidades, buckets ou segredos — ver `build_sanitized_context` em [llm_enrichment.py](backend/app/modules/llm_enrichment.py) |

### Variáveis de ambiente (backend)

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `APPSHIELD_DB_PATH` | `backend/data/appshield360.db` | Arquivo do banco SQLite |
| `APPSHIELD_SEED_DEMO_DATA` | `true` | Insere os três targets de demonstração na criação do banco |
| `APPSHIELD_BOOTSTRAP_ADMIN_USERNAME` | `admin` | Nome do primeiro administrador |
| `APPSHIELD_BOOTSTRAP_ADMIN_PASSWORD` | gerada e exibida no console | Senha temporária do primeiro administrador (12–128 caracteres) |
| `APPSHIELD_HOST` / `APPSHIELD_PORT` | `127.0.0.1` / `8000` | Endereço de escuta |
| `APPSHIELD_TLS_CERT_FILE` / `APPSHIELD_TLS_KEY_FILE` | vazio | Certificado e chave PEM para HTTPS nativo |
| `APPSHIELD_TLS_KEY_PASSWORD` | vazio | Senha da chave privada, se houver |
| `APPSHIELD_BEHIND_TLS_PROXY` | `false` | Declara que um reverse proxy confiável termina o HTTPS |
| `APPSHIELD_FORWARDED_ALLOW_IPS` | `127.0.0.1` | IPs do proxy autorizados a informar o IP real do cliente |
| `APPSHIELD_FRONTEND_DIST` | `frontend/dist` | Pasta do dashboard compilado (vazio desabilita) |
| `APPSHIELD_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Origens permitidas (`*` é recusado) |
| `APPSHIELD_ENABLE_DOCS` | `false` | Habilita `/docs`, `/redoc` e `/openapi.json` |
| `APPSHIELD_ALLOW_LIVE_PROBE` | `false` | Habilita o probe passivo de OpenAPI contra o `base_url` do target |
| `APPSHIELD_PROBE_ALLOWED_HOSTS` | vazio | Hosts autorizados para o probe, separados por vírgula |
| `APPSHIELD_OSV_ENABLED` | `false` | Consulta vulnerabilidades na OSV.dev |
| `APPSHIELD_OSV_API_URL` | `https://api.osv.dev` | Endpoint da OSV (espelho interno, se houver) |
| `APPSHIELD_LLM_ENABLED` | `false` | Habilita o texto gerado por LLM no AI Insights |
| `APPSHIELD_LLM_BASE_URL` | vazio | Endpoint compatível com OpenAI, ex.: `https://api.openai.com/v1` ou `https://<recurso>.openai.azure.com/openai/v1` |
| `APPSHIELD_LLM_API_KEY` | vazio | Credencial do provedor |
| `APPSHIELD_LLM_MODEL` | vazio | Modelo ou deployment |

### Limitações conhecidas

- **Nó único:** SQLite e rate limiting por processo. Execute com um único worker; para alta disponibilidade seria necessário migrar para um banco servidor.
- **Banco sem criptografia em repouso:** o arquivo contém relatórios, hashes de senha e hashes de sessão. Proteja-o com permissões restritas e criptografia de disco.
- **Sem SSO/OIDC e sem MFA:** as contas são locais, com um único fator.
- **Token de sessão no navegador:** fica em `sessionStorage`; a CSP restrita reduz, mas não elimina, o risco de roubo por XSS.
- **LLM validado apenas contra um provedor simulado:** o contrato é o de `chat/completions` da OpenAI; a integração com um provedor real (OpenAI, Azure OpenAI) ainda precisa ser homologada. A saída do modelo é texto não verificado: revise antes de agir.
- **OSV:** a severidade vem do rótulo do advisory ou do vetor CVSS v3 (advisories só com CVSS v4 são tratados como médios) e a versão corrigida sugerida é a menor correção acima da versão atual para cada advisory. Não substitui um scanner SCA no pipeline.
- **Análise declarativa:** os achados derivam do manifesto informado (e de OpenAPI, se fornecido); não há varredura ativa de portas nem exploração.
