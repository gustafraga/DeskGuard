# DeskGuard

**Agente local de diagnóstico e suporte N1/N2 para Windows — com catálogo fechado, guardrails de IA e chamado pronto em 1 clique.**

O DeskGuard é uma ferramenta **100% local** (sem SaaS, sem telemetria) para Service Desk Windows. O técnico descreve o sintoma em português ou escolhe um cenário comum (impressora, internet, pastas de rede/AD, lentidão); o sistema seleciona **apenas diagnósticos aprovados de um catálogo fechado**, coleta evidências reais via PowerShell/WMI, separa **problema confirmado** de **verificação inconclusiva**, permite aplicar ações corretivas com confirmação + re-verificação automática e entrega o **texto pronto para colar no chamado**.

---

## Diferenciais de arquitetura e Engenharia de IA

1. **Tool Calling com Guardrails Rígidos (`src/deskguard/ai/`):** o LLM nunca tem acesso a um shell livre. Na triagem ele só pode escolher IDs `READ_ONLY` existentes no catálogo; qualquer ID inventado ou ação `MODIFYING` infiltrada é descartada pelo validador determinístico.
2. **Grounding nas Evidências e Redação de Dados:** antes de pedir explicação ao modelo, as evidências passam por truncamento e redação de chaves sensíveis (`token`, `secret`, `password`, `api_key`). Se uma etapa for `inconclusive` (ex.: falta de permissão ou RSAT ausente), um guardrail impede que a resposta mascare a limitação como aprovação.
3. **Três modos plugáveis (Zero Lock-in / LGPD):**
   - **Ollama local** (`http://127.0.0.1:11434`, ex.: `qwen2.5:7b`) — 100% offline, nenhum dado sai da máquina;
   - **Google Gemini API** (`gemini-2.5-flash` via REST stdlib, sem SDK pesado);
   - **Fallback determinístico sem IA** — se não houver chave ou o modelo cair, o atendimento continua funcionando por playbooks locais.
4. **Ciclo Detectar → Corrigir → Re-verificar:** ações modificadoras (`Capability.MODIFYING`) exigem modal de confirmação explícita, registram aprovação em trilha de auditoria SQLite e reexecutam o diagnóstico para comprovar o antes/depois.
5. **Suíte de Evals e Segurança (`tests/unit/test_ai_evals.py`):** avalia acurácia de seleção de ferramentas em queixas reais em pt-BR, resistência a prompt injection / comandos destrutivos, redação de segredos e degradação graciosa.

---

## Instalação rápida

Requisitos: **Windows 10/11 ou Server 2019+**, **Python 3.11+** e **Windows PowerShell 5.1**.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,desktop]"

# Rodar suíte completa (unitários + integração API + evals de IA)
python -m pytest -q
```

Abrir a aplicação:

```powershell
python -m deskguard desktop   # janela nativa Windows (WebView2) ou scripts\DeskGuard.bat
python -m deskguard serve     # interface web local em http://127.0.0.1:8765/
```

Gerar executável único (`dist\DeskGuard.exe`, sem precisar de Python na máquina do usuário):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

---

## Configurar o Assistente de IA (opcional)

Pela interface em **Ambiente e segurança**, ou por variáveis de ambiente:

```powershell
# Opção A — Ollama 100% local / offline
$env:DESKGUARD_AI_PROVIDER = "ollama"
$env:DESKGUARD_AI_MODEL = "qwen2.5:7b"

# Opção B — Google Gemini API
$env:DESKGUARD_AI_PROVIDER = "gemini"
$env:GEMINI_API_KEY = "sua-chave-aqui"
```

Sem nenhuma variável configurada, o DeskGuard opera normalmente no modo determinístico local.

---

## Catálogo fechado (19 procedimentos)

### Diagnósticos (`READ_ONLY` — 10 procedimentos)

| ID | O que verifica |
|---|---|
| `system.overview` | Versão do Windows, fabricante/modelo, uptime, privilégio do processo e volumes de disco |
| `performance.resources` | Saturação de RAM e CPU, top 8 processos por memória, dias sem reiniciar e espaço em disco |
| `system.stability` | Reinicialização pendente (Windows Update/CBS), programas no boot e crashes/BSOD nas últimas 72h (Event Viewer) |
| `corporate.workspace` | Pastas SMB mapeadas, ingresso Entra ID/SSO (`dsregcmd`), proxy/VPN ativa, sincronia de horário W32Time e validade de certificados digitais (e-CPF/e-CNPJ) |
| `network.configuration` | Adaptadores, IPv4/IPv6, gateway padrão, servidores DNS, rotas e perfil de rede |
| `network.connectivity` | DNS, ICMP e portas TCP **somente** em destinos autorizados (`allowed_targets.json`) |
| `printers.status` | Impressoras físicas vs. virtuais, tradução de falhas (ex.: papel travado), fila e Spooler |
| `services.status` | Estado, inicialização e dependências de serviços críticos (Spooler, DNS, DHCP, WLAN, Windows Update, WMI/RPC) |
| `ad.self_status` | Conta do usuário logado no Active Directory (bloqueio, expiração) e `Test-ComputerSecureChannel`, sem pedir senha |
| `security.audit` | Windows Firewall por perfil, antivírus/Defender, UAC, bloqueio de tela, RDP, BitLocker e conta Guest |

### Caixa de Ferramentas / Manutenção controlada (`MODIFYING` — 9 ações com confirmação explícita)

| ID | Privilégio | Ação de 1 clique |
|---|---|---|
| `maintenance.optimize_memory` | Usuário | **PC Boost / Otimizar RAM:** devolve páginas de memória ociosas (`EmptyWorkingSet`) sem fechar apps |
| `maintenance.clean_temp_files` | Usuário | Remove arquivos temporários com mais de 7 dias em `%TEMP%` e `C:\Windows\Temp` |
| `maintenance.empty_recycle_bin` | Usuário | Esvazia a Lixeira do usuário atual para recuperar espaço imediato |
| `maintenance.flush_dns` | Usuário | Redefine o cache DNS (`ipconfig /flushdns`) |
| `maintenance.gpupdate` | Usuário | Reaplica Políticas de Grupo do usuário (`gpupdate /target:user /force`) |
| `maintenance.purge_kerberos` | Usuário | Renova tickets Kerberos da sessão (`klist purge`) para destravar pastas SMB após troca de senha/grupo |
| `maintenance.resync_time` | Administrador | Ressincroniza o relógio com o servidor NTP/domínio (`w32tm /resync`) |
| `maintenance.restart_spooler` | Administrador | Inicia ou reinicia o serviço `Spooler` e valida se retornou a `Running` |
| `maintenance.clear_print_queue` | Administrador | Para o Spooler, apaga arquivos `.SPL`/`.SHD` corrompidos na pasta de spool e religa o serviço |

---

## Uso pela CLI

```powershell
# Triagem completa por sintoma em linguagem natural (gera plano + diagnóstico + texto do chamado)
python -m deskguard triage "impressora do financeiro não imprime e tem fila presa"
python -m deskguard triage "computador muito lento e travando" --mode demo

# Execução individual de procedimentos
python -m deskguard list
python -m deskguard run performance.resources
python -m deskguard run maintenance.flush_dns --approve

# Governança de destinos de rede e limpeza do banco local
python -m deskguard targets add 10.0.0.5 --port 9100 --description "Impressora 2o andar"
python -m deskguard db clean
```

---

## Arquitetura e controles de segurança

```text
Janela nativa (pywebview) / Navegador / CLI
        │  HTTP 127.0.0.1 + Host check + CSRF + CSP sem CDN
        ▼
  API FastAPI (api/) ──► AIAssistant com Guardrails (ai/)
        │                       │ (Ollama / Gemini / Fallback local)
        ▼                       ▼
  ExecutionService ────► Catálogo tipado de Procedures (procedures/)
                                │
                        Collectors: stdlib + scripts .ps1 (-EncodedCommand + JSON isolado)
                                │
                        SQLite local (%LOCALAPPDATA%\DeskGuard)
```

Documentação detalhada: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY.md](docs/SECURITY.md), [docs/ROADMAP.md](docs/ROADMAP.md) e [docs/RUNBOOK.md](docs/RUNBOOK.md).

## Licença

MIT.
