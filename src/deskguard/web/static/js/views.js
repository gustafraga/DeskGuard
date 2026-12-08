// Views da interface do DeskGuard — focada no fluxo de Atendimento de Service Desk.

import { api, downloadBlob, exportReport } from './api.js';
import {
  card,
  clear,
  confirmActionModal,
  copyToClipboard,
  definitionList,
  emptyState,
  executionStatusBadge,
  formatDateTime,
  formatDuration,
  h,
  jsonBlock,
  outcomeBadge,
  pageHeader,
  severityBadge,
  statusBadge,
  toast,
} from './ui.js';

const TOOLBOX_ACTIONS = [
  {
    id: 'maintenance.optimize_memory',
    title: 'Otimizar Memória RAM',
    shortLabel: 'Otimizar RAM',
    hint: 'Devolve memória ociosa dos processos (PC Boost) sem fechar aplicativos.',
    group: 'Desempenho & Disco',
    requiresAdmin: false,
    iconPaths: ['M13 2L3 14h9l-1 8 10-12h-9l1-8z'],
  },
  {
    id: 'maintenance.clean_temp_files',
    title: 'Limpar Temporários (> 7 dias)',
    shortLabel: 'Limpar Temp',
    hint: 'Remove arquivos temporários antigos preservando arquivos recentes e em uso.',
    group: 'Desempenho & Disco',
    requiresAdmin: false,
    iconPaths: ['M3 6h18', 'M8 6V4h8v2', 'M19 6l-1 14H6L5 6'],
  },
  {
    id: 'maintenance.empty_recycle_bin',
    title: 'Esvaziar Lixeira',
    shortLabel: 'Esvaziar',
    hint: 'Libera imediatamente o espaço em disco ocupado pelos itens na Lixeira.',
    group: 'Desempenho & Disco',
    requiresAdmin: false,
    iconPaths: ['M3 6h18', 'M10 11v6', 'M14 11v6', 'M5 6l1 14h12l1-14'],
  },
  {
    id: 'maintenance.flush_dns',
    title: 'Limpar Cache DNS',
    shortLabel: 'Flush DNS',
    hint: 'Executa ipconfig /flushdns para corrigir falhas de navegação e resolução.',
    group: 'Rede, Domínio & Identidade',
    requiresAdmin: false,
    iconPaths: ['M12 20h.01', 'M5 12.85a10 10 0 0 1 14 0', 'M8.5 16.43a5 5 0 0 1 7 0'],
  },
  {
    id: 'maintenance.gpupdate',
    title: 'Atualizar Políticas (GPO)',
    shortLabel: 'gpupdate',
    hint: 'Reaplica mapeamentos de pasta, impressoras e regras do domínio AD.',
    group: 'Rede, Domínio & Identidade',
    requiresAdmin: false,
    iconPaths: ['M12 3l7 3v6c0 5-3.5 8-7 9-3.5-1-7-4-7-9V6l7-3Z'],
  },
  {
    id: 'maintenance.purge_kerberos',
    title: 'Renovar Tickets Kerberos',
    shortLabel: 'klist purge',
    hint: 'Resolve acesso negado em pastas SMB após troca de senha ou grupo AD.',
    group: 'Rede, Domínio & Identidade',
    requiresAdmin: false,
    iconPaths: ['M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4'],
  },
  {
    id: 'maintenance.resync_time',
    title: 'Sincronizar Relógio (NTP)',
    shortLabel: 'Sincronizar',
    hint: 'Alinha o horário (w32tm /resync) para evitar falhas de login AD e HTTPS.',
    group: 'Rede, Domínio & Identidade',
    requiresAdmin: true,
    iconPaths: ['M12 7v5l3 2', 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z'],
  },
  {
    id: 'maintenance.restart_spooler',
    title: 'Reiniciar Fila Spooler',
    shortLabel: 'Reiniciar',
    hint: 'Reinicia o serviço Print Spooler quando a impressora para de responder.',
    group: 'Impressão Corporativa',
    requiresAdmin: true,
    iconPaths: ['M6 9V3h12v6', 'M6 14h12v7H6z'],
  },
  {
    id: 'maintenance.clear_print_queue',
    title: 'Limpar Fila de Impressão Travada',
    shortLabel: 'Limpar fila',
    hint: 'Remove arquivos .SPL/.SHD corrompidos que travam o Spooler.',
    group: 'Impressão Corporativa',
    requiresAdmin: true,
    iconPaths: ['M6 9V3h12v6', 'M4 11h16v5H4z', 'M9 17h6'],
  },
];

const REMEDIATION_BY_ID = Object.fromEntries(TOOLBOX_ACTIONS.map((a) => [a.id, a]));

const SCENARIOS = [
  {
    id: 'printer',
    title: 'Impressora não imprime',
    description: 'Verifica impressoras físicas, papel travado, trabalhos presos na fila e o serviço Spooler.',
    keywords: ['impressora', 'imprimir', 'impressão', 'papel', 'fila', 'spooler', 'toner'],
    procedures: ['printers.status', 'services.status'],
    remediation: REMEDIATION_BY_ID['maintenance.restart_spooler'],
    iconPaths: ['M6 9V3h12v6', 'M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2', 'M6 14h12v7H6z'],
  },
  {
    id: 'internet',
    title: 'Internet, VPN ou Proxy',
    description: 'Checa adaptadores, IP/DNS, alcance de rede, túnel VPN ativo, proxy preso e serviços.',
    keywords: ['internet', 'rede', 'wifi', 'wi-fi', 'cabo', 'dns', 'site', 'navegar', 'offline', 'vpn', 'proxy'],
    procedures: ['network.configuration', 'network.connectivity', 'corporate.workspace', 'services.status'],
    remediation: REMEDIATION_BY_ID['maintenance.flush_dns'],
    iconPaths: ['M12 20h.01', 'M2 8.82a15 15 0 0 1 20 0', 'M5 12.85a10 10 0 0 1 14 0', 'M8.5 16.43a5 5 0 0 1 7 0'],
  },
  {
    id: 'ad_shares',
    title: 'Pastas da rede, AD, SSO e Certificados',
    description: 'Cruza bloqueio/expiração no AD, pastas SMB mapeadas, token SSO/Entra ID, relógio e e-CPF/CNPJ.',
    keywords: ['pasta', 'pastas', 'mapeada', 'smb', 'acesso negado', 'senha', 'conta', 'bloqueada', 'domínio', 'ad', 'sso', 'certificado'],
    procedures: ['ad.self_status', 'corporate.workspace', 'network.configuration'],
    remediation: REMEDIATION_BY_ID['maintenance.purge_kerberos'],
    iconPaths: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  },
  {
    id: 'slow_pc',
    title: 'Computador lento ou travando',
    description: 'Analisa consumo de RAM/CPU, top processos, programas abrindo no boot, dias ligado e disco.',
    keywords: ['lento', 'lentidão', 'travando', 'trava', 'memória', 'ram', 'cpu', 'disco', 'cheio', 'boot'],
    procedures: ['performance.resources', 'system.stability', 'services.status'],
    remediation: REMEDIATION_BY_ID['maintenance.optimize_memory'],
    iconPaths: ['M12 14l4-4', 'M3.34 19a10 10 0 1 1 17.32 0'],
  },
  {
    id: 'app_crash',
    title: 'App fechando, erro ou pós-update',
    description: 'Busca falhas de Outlook/Teams/ERP e desligamentos nas últimas 72h, além de reinício pendente.',
    keywords: ['fechando', 'crash', 'erro', 'outlook', 'teams', 'tela azul', 'update', 'atualização'],
    procedures: ['system.stability', 'performance.resources', 'services.status'],
    remediation: REMEDIATION_BY_ID['maintenance.optimize_memory'],
    iconPaths: ['M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z', 'M12 9v4', 'M12 17h.01'],
  },
  {
    id: 'general',
    title: 'Check-up completo & Segurança',
    description: 'Inventário da estação, recursos, estabilidade, ambiente corporativo e auditoria Defender/Firewall/BitLocker.',
    keywords: ['geral', 'triagem', 'completo', 'tudo', 'inventário', 'segurança', 'antivírus', 'firewall'],
    procedures: ['system.overview', 'performance.resources', 'system.stability', 'corporate.workspace', 'security.audit'],
    remediation: null,
    iconPaths: ['M9 11l3 3L22 4', 'M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11'],
  },
];

function svgIcon(paths, className = 'scenario-icon') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', className);
  svg.setAttribute('aria-hidden', 'true');
  paths.forEach((d) => {
    const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p.setAttribute('d', d);
    svg.appendChild(p);
  });
  return svg;
}

function matchScenarioFromText(text) {
  const fallback = SCENARIOS[SCENARIOS.length - 1];
  const norm = (text || '').trim().toLowerCase();
  if (!norm) return fallback;
  let best = fallback;
  let bestScore = 0;
  SCENARIOS.forEach((sc) => {
    const score = sc.keywords.reduce((acc, kw) => (norm.includes(kw) ? acc + 1 : acc), 0);
    if (score > bestScore) {
      bestScore = score;
      best = sc;
    }
  });
  return best;
}

async function executeToolboxAction(action, mode, onDone) {
  let spec = null;
  try {
    spec = await api.procedure(action.id);
  } catch (_) {}
  if (mode === 'live') {
    const confirmed = await confirmActionModal({
      title: (spec && spec.title) || action.title,
      summary: (spec && spec.description) || action.hint,
      riskNotes: (spec && spec.risk_notes) || [],
      requiresAdmin: action.requiresAdmin,
    });
    if (!confirmed) return null;
  }
  const exec = await runSingleProcedure(action.id, {}, mode, true);
  const firstStep = (exec.steps && exec.steps[0]) || {};
  const tone = firstStep.status === 'pass' ? 'success' : firstStep.status === 'fail' ? 'error' : 'info';
  toast(firstStep.message || `${action.title} concluído.`, tone);
  if (onDone) onDone(exec);
  return exec;
}

function meterTone(pct) {
  if (pct >= 90) return 'is-fail';
  if (pct >= 80) return 'is-warn';
  return 'is-ok';
}

function procedureBadges(spec) {
  return h('div', { class: 'proc-meta' }, [
    spec.read_only
      ? h('span', { class: 'badge ok', text: 'Somente leitura' })
      : h('span', { class: 'badge warn', text: 'Altera o sistema (pede confirmação)' }),
    spec.privilege === 'elevated'
      ? h('span', { class: 'badge warn', text: 'Requer Administrador' })
      : h('span', { class: 'badge muted', text: 'Usuário padrão' }),
  ]);
}

function renderTechnicalTables(tables) {
  if (!tables || tables.length === 0) return null;
  return h(
    'div',
    { class: 'technical-view' },
    tables.map((table) =>
      h('div', { class: 'technical-table' }, [
        h('h4', { text: table.title }),
        h('div', { class: 'table-wrap' }, [
          h('table', {}, [
            h('thead', {}, h('tr', {}, table.columns.map((column) => h('th', { scope: 'col', text: column })))),
            h(
              'tbody',
              {},
              (table.rows || []).map((row) => h('tr', {}, row.map((cell) => h('td', { text: cell })))),
            ),
          ]),
        ]),
      ]),
    ),
  );
}

function rawDetails(evidence) {
  if (!evidence || !Object.keys(evidence).length) return null;
  return h('details', { class: 'accordion' }, [
    h('summary', { text: 'Ver JSON bruto da coleta' }),
    jsonBlock(evidence),
  ]);
}

function renderStepResults(steps) {
  if (!steps || steps.length === 0) {
    return emptyState('Nenhuma verificação foi registrada nesta execução.');
  }
  return h(
    'div',
    {},
    steps.map((step) =>
      h('div', { class: 'result-block' }, [
        h('div', { class: 'result-head' }, [
          h('span', { class: 'result-title', text: step.title }),
          h('span', { class: 'badge-row' }, [
            statusBadge(step.status),
            step.severity && step.severity !== 'info' ? severityBadge(step.severity) : null,
            step.simulated ? h('span', { class: 'badge info', text: 'Simulado' }) : null,
          ]),
        ]),
        h('p', { class: 'result-message', text: step.message }),
        step.remediation
          ? h('p', { class: 'result-message' }, [h('strong', { text: 'Recomendação: ' }), step.remediation])
          : null,
        renderTechnicalTables(step.technical_sections),
        rawDetails(step.evidence),
      ]),
    ),
  );
}

async function waitForExecution(executionId, onUpdate) {
  let attempt = 0;
  for (;;) {
    const execution = await api.execution(executionId);
    if (onUpdate) onUpdate(execution);
    if (execution.status !== 'queued' && execution.status !== 'running') {
      return execution;
    }
    attempt += 1;
    if (attempt > 300) {
      throw new Error('Tempo esgotado aguardando a conclusão da verificação.');
    }
    await new Promise((resolve) => window.setTimeout(resolve, 450));
  }
}

async function runSingleProcedure(procedureId, params, mode, approved) {
  const accepted = await api.run(procedureId, params || {}, mode, approved);
  return waitForExecution(accepted.execution_id);
}

function buildTicketSummary({ symptom, scenario, executions, fixExecution, hostInfo }) {
  const lines = [];
  const now = new Date().toLocaleString('pt-BR');
  const isDemo = executions.some((ex) => ex.mode === 'demo');

  lines.push(`# Atendimento Service Desk — ${scenario.title}`);
  lines.push(`Data/hora: ${now}`);
  if (hostInfo) {
    lines.push(`Equipamento/SO: ${hostInfo.platform} | Admin: ${hostInfo.is_admin ? 'Sim' : 'Não'}`);
  }
  lines.push(`Origem dos dados: ${isDemo ? 'SIMULAÇÃO (modo demonstração)' : 'DADOS REAIS do equipamento'}`);
  if (symptom && symptom.trim()) {
    lines.push(`Relato do usuário: ${symptom.trim()}`);
  }
  lines.push('');

  const allSteps = [];
  executions.forEach((ex) => {
    (ex.steps || []).forEach((st) => allSteps.push({ procTitle: ex.procedure_title, ...st }));
  });

  const problems = allSteps.filter((s) => s.status === 'fail' || s.status === 'warn');
  const inconclusive = allSteps.filter((s) => s.status === 'inconclusive');
  const passed = allSteps.filter((s) => s.status === 'pass');

  lines.push('## Diagnóstico encontrado');
  if (problems.length) {
    problems.forEach((p) => {
      const tag = p.status === 'fail' ? '[PROBLEMA]' : '[ATENÇÃO]';
      lines.push(`- ${tag} ${p.title}: ${p.message}`);
      if (p.remediation) lines.push(`  Recomendação: ${p.remediation}`);
    });
  } else {
    lines.push('- Nenhum problema confirmado nas verificações executadas.');
  }

  if (inconclusive.length) {
    lines.push('');
    lines.push('## Limitações da coleta (não verificado)');
    inconclusive.forEach((inc) => {
      lines.push(`- ${inc.title}: ${inc.message}`);
    });
  }

  if (fixExecution) {
    lines.push('');
    lines.push('## Ação corretiva executada');
    (fixExecution.steps || []).forEach((st) => {
      lines.push(`- ${fixExecution.procedure_title} (${st.status}): ${st.message}`);
    });
  }

  lines.push('');
  lines.push('## Verificações aprovadas');
  if (passed.length) {
    passed.forEach((ok) => lines.push(`- [OK] ${ok.title}: ${ok.message}`));
  } else {
    lines.push('- Nenhuma.');
  }

  lines.push('');
  lines.push(`Execuções registradas: ${executions.map((e) => `${e.procedure_id} (${e.id.slice(0, 8)})`).join(', ')}`);
  return lines.join('\n');
}

// ------------------------------------------------------------------- Novo atendimento
export async function renderTriage(root) {
  clear(root);

  let demoMode = false;
  const modeCheckbox = h('input', {
    type: 'checkbox',
    onchange: (e) => {
      demoMode = e.target.checked;
    },
  });

  const modeSwitch = h('label', { class: 'mode-toggle', title: 'Roda dados simulados sem tocar no Windows real' }, [
    modeCheckbox,
    'Usar dados simulados (demonstração)',
  ]);

  root.append(
    pageHeader(
      'Central de Operação & Copiloto',
      'Saúde ao vivo da máquina, botões de ação rápida e investigação assistida com chamado pronto.',
      modeSwitch,
    ),
  );

  // 1. Medidores de Pulso ao Vivo (RAM + Boost, Disco + Temp, Sessão/Uptime, AD/Assistente)
  const pulseGrid = h('div', { class: 'pulse-grid' }, [
    h('div', { class: 'pulse-card' }, [h('span', { class: 'pulse-label', text: 'Carregando pulso da estação…' })]),
  ]);
  root.append(pulseGrid);

  let hostInfo = null;
  let aiInfo = null;
  let selfStatusCache = null;

  async function refreshPulse() {
    try {
      const [pulse, health, ai] = await Promise.all([
        api.pulse(),
        hostInfo ? Promise.resolve(hostInfo) : api.health(),
        aiInfo ? Promise.resolve(aiInfo) : api.aiStatus().catch(() => null),
      ]);
      hostInfo = health;
      aiInfo = ai;

      const memPct = (pulse.memory && pulse.memory.load_percent) || 0;
      const memUsed = pulse.memory && pulse.memory.used_gb;
      const memTotal = pulse.memory && pulse.memory.total_gb;
      const disk = pulse.disk || {};
      const diskPct = disk.used_percent || 0;
      const tempEst = pulse.temp_estimate || { mb: 0, files: 0 };
      const upH = pulse.uptime_hours;
      const upTxt = upH === null || upH === undefined ? '—' : upH >= 24 ? `${(upH / 24).toFixed(1)} dias ligado` : `${upH} h ligado`;

      const boostBtn = h('button', {
        type: 'button',
        class: 'small primary',
        text: 'Otimizar RAM',
        onclick: async () => {
          boostBtn.disabled = true;
          try {
            await executeToolboxAction(REMEDIATION_BY_ID['maintenance.optimize_memory'], demoMode ? 'demo' : 'live', refreshPulse);
          } finally {
            boostBtn.disabled = false;
          }
        },
      });

      const tempBtn = h('button', {
        type: 'button',
        class: 'small',
        text: 'Limpar Temp',
        onclick: async () => {
          tempBtn.disabled = true;
          try {
            await executeToolboxAction(REMEDIATION_BY_ID['maintenance.clean_temp_files'], demoMode ? 'demo' : 'live', refreshPulse);
          } finally {
            tempBtn.disabled = false;
          }
        },
      });

      const aiLabel =
        !ai || ai.provider === 'none'
          ? 'Regras locais (sem LLM)'
          : `${ai.provider.toUpperCase()} · ${ai.model}`;

      const adSummaryNode = h('div', { class: 'pulse-sub', text: 'Minha Conta / Confiança do Domínio…' });
      const applyAdSummary = (ss) => {
        if (!ss || !ss.username) {
          adSummaryNode.textContent = `Privilégio: ${pulse.is_admin ? 'Administrador' : 'Usuário padrão'}`;
          return;
        }
        const acc = ss.account || {};
        const trust = ss.domain_trust || {};
        const trustTxt = trust.checked ? (trust.ok ? 'Confiança OK' : 'Confiança quebrada') : 'Fora de domínio/RSAT';
        const accTxt = acc.status === 'pass' ? 'Conta OK' : acc.status === 'fail' || acc.status === 'warn' ? 'Alerta AD' : trustTxt;
        adSummaryNode.textContent = `${accTxt} · ${pulse.is_admin ? 'Admin' : 'Usuário padrão'}`;
      };

      if (selfStatusCache) {
        applyAdSummary(selfStatusCache);
      } else {
        api.adSelfStatus().then((ss) => {
          selfStatusCache = ss;
          applyAdSummary(ss);
        }).catch(() => applyAdSummary(null));
      }

      clear(pulseGrid);
      pulseGrid.append(
        h('div', { class: 'pulse-card' }, [
          h('div', { class: 'pulse-top' }, [
            h('span', { class: 'pulse-label', text: 'Memória RAM' }),
            boostBtn,
          ]),
          h('div', { class: 'pulse-value', text: memPct ? `${memPct}%` : '—' }),
          h('div', { class: 'meter' }, [h('div', { class: `meter-fill ${meterTone(memPct)}`, style: `width:${Math.min(100, memPct)}%` })]),
          h('div', { class: 'pulse-sub', text: memTotal ? `${memUsed} GB em uso de ${memTotal} GB` : 'Leitura local' }),
        ]),
        h('div', { class: 'pulse-card' }, [
          h('div', { class: 'pulse-top' }, [
            h('span', { class: 'pulse-label', text: `Disco ${disk.path || 'C:\\'}` }),
            tempBtn,
          ]),
          h('div', { class: 'pulse-value', text: disk.total_gb ? `${disk.free_gb} GB livres` : '—' }),
          h('div', { class: 'meter' }, [h('div', { class: `meter-fill ${meterTone(diskPct)}`, style: `width:${Math.min(100, diskPct)}%` })]),
          h('div', { class: 'pulse-sub', text: `${diskPct}% usado · Temp (>7d): ~${tempEst.mb} MB` }),
        ]),
        h('div', { class: 'pulse-card' }, [
          h('div', { class: 'pulse-top' }, [
            h('span', { class: 'pulse-label', text: 'Estação & Sessão' }),
            h('span', { class: `badge ${upH >= 168 ? 'warn' : 'ok'}`, text: upTxt }),
          ]),
          h('div', { class: 'pulse-value', text: pulse.hostname || 'Windows' }),
          h('div', { class: 'pulse-sub', text: `Usuário: ${pulse.user_domain ? `${pulse.user_domain}\\` : ''}${pulse.username}` }),
          adSummaryNode,
        ]),
        h('div', { class: 'pulse-card' }, [
          h('div', { class: 'pulse-top' }, [
            h('span', { class: 'pulse-label', text: 'Copiloto & Catálogo' }),
            h('a', { href: '#/settings', style: 'font-size:12px', text: 'Configurar' }),
          ]),
          h('div', { class: 'pulse-value', text: `${health.procedures || 19} rotinas` }),
          h('div', { class: 'pulse-sub', text: `IA: ${aiLabel}` }),
          h('div', { class: 'pulse-sub' }, [h('a', { href: '#/toolbox', text: 'Abrir todas as 9 ações rápidas →' })]),
        ]),
      );
    } catch (_) {
      clear(pulseGrid);
    }
  }
  refreshPulse();

  // 2. Barra rápida de Ações Corporativas (1 clique com confirmação + auditoria)
  root.append(
    h('div', { class: 'section-heading' }, [
      h('h2', { text: 'Ações rápidas de manutenção (1 clique)' }),
      h('a', { href: '#/toolbox', style: 'font-size:12.5px', text: 'Ver Caixa de Ferramentas completa (9 ações) →' }),
    ]),
  );

  const featuredActions = [
    REMEDIATION_BY_ID['maintenance.optimize_memory'],
    REMEDIATION_BY_ID['maintenance.clean_temp_files'],
    REMEDIATION_BY_ID['maintenance.flush_dns'],
    REMEDIATION_BY_ID['maintenance.purge_kerberos'],
    REMEDIATION_BY_ID['maintenance.gpupdate'],
    REMEDIATION_BY_ID['maintenance.restart_spooler'],
  ];

  root.append(
    h(
      'div',
      { class: 'quick-actions-grid' },
      featuredActions.map((act) => {
        const btn = h('button', {
          type: 'button',
          class: 'small',
          text: 'Executar',
          onclick: async () => {
            btn.disabled = true;
            btn.textContent = 'Executando…';
            try {
              await executeToolboxAction(act, demoMode ? 'demo' : 'live', refreshPulse);
            } catch (err) {
              toast(`Falha: ${err.message}`, 'error');
            } finally {
              btn.disabled = false;
              btn.textContent = 'Executar';
            }
          },
        });
        return h('div', { class: 'quick-action-tile' }, [
          h('div', { class: 'quick-action-head' }, [
            svgIcon(act.iconPaths),
            h('div', {}, [
              h('p', { class: 'quick-action-title', text: act.title }),
              h('p', { class: 'quick-action-desc', text: act.hint }),
            ]),
          ]),
          h('div', { class: 'quick-action-foot' }, [
            act.requiresAdmin
              ? h('span', { class: 'badge warn', text: 'Admin' })
              : h('span', { class: 'badge muted', text: 'Usuário' }),
            btn,
          ]),
        ]);
      }),
    ),
  );

  // 3. Copiloto de Investigação & Chamado Pronto
  root.append(
    h('div', { class: 'section-heading' }, [
      h('h2', { text: 'Investigar problema e gerar texto do chamado' }),
      h('span', { text: 'Descreva o caso para a IA escolher os diagnósticos ou clique em um playbook corporativo.' }),
    ]),
  );

  // Barra de descrição do sintoma (aciona triagem do agente com guardrails)
  const symptomInput = h('input', {
    type: 'text',
    placeholder: 'Descreva o problema em português (ex.: "impressora do 2º andar não imprime" ou "acesso negado na pasta da rede")…',
    'aria-label': 'Descreva o problema do atendimento',
    onkeydown: (e) => {
      if (e.key === 'Enter') {
        startFromSymptom();
      }
    },
  });
  const symptomBtn = h('button', {
    type: 'button',
    class: 'primary',
    text: 'Analisar e diagnosticar',
    onclick: () => startFromSymptom(),
  });
  root.append(h('div', { class: 'symptom-bar' }, [symptomInput, symptomBtn]));

  const scenarioButtons = new Map();
  const workspace = h('div', {});

  const grid = h(
    'div',
    { class: 'scenario-grid' },
    SCENARIOS.map((sc) => {
      const btn = h(
        'button',
        {
          type: 'button',
          class: 'scenario-card',
          onclick: () => startScenario(sc),
        },
        [
          svgIcon(sc.iconPaths),
          h('span', { class: 'scenario-title', text: sc.title }),
          h('span', { class: 'scenario-desc', text: sc.description }),
          h('span', { class: 'scenario-steps-hint', text: `${sc.procedures.length} verificações automáticas` }),
        ],
      );
      scenarioButtons.set(sc.id, btn);
      return btn;
    }),
  );

  root.append(grid);
  root.append(workspace);

  function setBusy(busy, activeId = null) {
    symptomBtn.disabled = busy;
    symptomInput.disabled = busy;
    scenarioButtons.forEach((btn, id) => {
      btn.disabled = busy;
      btn.classList.toggle('is-active', id === activeId);
    });
  }

  async function startFromSymptom() {
    const text = symptomInput.value.trim();
    if (!text) {
      await startScenario(SCENARIOS[SCENARIOS.length - 1]);
      return;
    }
    setBusy(true, null);
    clear(workspace);
    workspace.append(card('Planejando diagnóstico', h('p', { class: 'loading', text: 'Selecionando verificações seguras no catálogo…' })));
    try {
      const plan = await api.aiTriage(text);
      const dynamicScenario = {
        id: 'ai-plan',
        title: plan.intent_title || 'Diagnóstico guiado',
        procedures: plan.procedures,
        remediation: plan.suggested_remediation ? REMEDIATION_BY_ID[plan.suggested_remediation] || null : null,
        planMeta: plan,
      };
      await startScenario(dynamicScenario);
    } catch (_) {
      const matched = matchScenarioFromText(text);
      await startScenario(matched);
    }
  }

  async function startScenario(scenario, previousFix = null) {
    const mode = demoMode ? 'demo' : 'live';
    setBusy(true, scenario.id);
    clear(workspace);

    const planNote = scenario.planMeta
      ? `Plano (${scenario.planMeta.source === 'llm' ? `IA ${scenario.planMeta.model}` : 'regras locais'}): ${scenario.planMeta.rationale}`
      : null;

    const progressText = h('p', {
      class: 'loading',
      text: `Executando diagnóstico para "${scenario.title}" (1 de ${scenario.procedures.length})…`,
    });
    workspace.append(
      card('Diagnóstico em andamento', [
        planNote ? h('p', { style: 'margin-top:0; font-size:12.5px; color:var(--text-muted);', text: planNote }) : null,
        progressText,
      ]),
    );

    const executions = [];
    try {
      for (let i = 0; i < scenario.procedures.length; i += 1) {
        const procId = scenario.procedures[i];
        progressText.textContent = `Verificando ${procId} (${i + 1} de ${scenario.procedures.length})…`;
        const ex = await runSingleProcedure(procId, {}, mode, false);
        executions.push(ex);
      }
      renderTriageOutcome(scenario, executions, previousFix, mode);
    } catch (error) {
      clear(workspace);
      workspace.append(card('Não foi possível concluir o diagnóstico', emptyState(error.message)));
      toast(`Falha no diagnóstico: ${error.message}`, 'error');
    } finally {
      setBusy(false, scenario.id);
    }
  }

  function renderTriageOutcome(scenario, executions, fixExecution, mode) {
    clear(workspace);

    const allSteps = [];
    executions.forEach((ex) => {
      (ex.steps || []).forEach((st) => allSteps.push({ procId: ex.procedure_id, procTitle: ex.procedure_title, ...st }));
    });

    const fails = allSteps.filter((s) => s.status === 'fail');
    const warns = allSteps.filter((s) => s.status === 'warn');
    const incs = allSteps.filter((s) => s.status === 'inconclusive');
    const oks = allSteps.filter((s) => s.status === 'pass');

    let verdictClass = 'is-ok';
    let verdictTitle = 'Nenhum problema confirmado';
    let verdictSub = `${oks.length} verificação(ões) normal(is). Se o problema persistir, copie o relatório abaixo para escalonar o chamado.`;

    if (fails.length) {
      verdictClass = 'is-fail';
      verdictTitle = `${fails.length} problema(s) confirmado(s)`;
      verdictSub = fails[0].message;
    } else if (warns.length) {
      verdictClass = 'is-warn';
      verdictTitle = `${warns.length} ponto(s) de atenção encontrado(s)`;
      verdictSub = warns[0].message;
    } else if (incs.length) {
      verdictClass = 'is-unknown';
      verdictTitle = 'Nenhum erro confirmado, mas parte da coleta ficou pendente';
      verdictSub = `${incs.length} item(ns) não pôde(ram) ser verificado(s) com o privilégio ou ambiente atual.`;
    }

    const banner = h('div', { class: `verdict-banner ${verdictClass}` }, [
      h('div', {}, [
        h('h3', { text: verdictTitle }),
        h('p', { text: verdictSub }),
      ]),
      mode === 'demo' ? h('span', { class: 'badge info', text: 'Simulação' }) : h('span', { class: 'badge muted', text: 'Dados reais' }),
    ]);

    const ordered = [].concat(fails, warns, incs);
    const findingNodes = ordered.length
      ? h(
          'div',
          { class: 'finding-list' },
          ordered.map((item) => {
            const tone = item.status === 'fail' ? 'fail' : item.status === 'warn' ? 'warn' : 'unknown';
            return h('div', { class: `finding-item tone-${tone}` }, [
              h('div', { class: 'finding-head' }, [
                h('span', { class: 'finding-title', text: item.title }),
                statusBadge(item.status),
              ]),
              h('p', { class: 'finding-msg', text: item.message }),
              item.remediation ? h('p', { class: 'finding-rec', text: `O que fazer: ${item.remediation}` }) : null,
            ]);
          }),
        )
      : h('p', { class: 'loading', text: 'Todas as etapas aplicáveis passaram sem desvios.' });

    const okAccordion = oks.length
      ? h('details', { class: 'accordion', style: 'margin-top:12px' }, [
          h('summary', { text: `Ver ${oks.length} verificação(ões) que estão OK` }),
          h(
            'div',
            { class: 'finding-list', style: 'margin-top:8px' },
            oks.map((item) =>
              h('div', { class: 'finding-item tone-ok' }, [
                h('div', { class: 'finding-head' }, [
                  h('span', { class: 'finding-title', text: item.title }),
                  statusBadge('pass'),
                ]),
                h('p', { class: 'finding-msg', text: item.message }),
              ]),
            ),
          ),
        ])
      : null;

    // Ação corretiva guiada (Detectar -> Corrigir -> Verificar novamente)
    let remediationBlock = null;
    if (scenario.remediation) {
      const rem = scenario.remediation;
      const runFixBtn = h('button', {
        type: 'button',
        text: rem.title,
        onclick: async () => {
          let spec = null;
          try {
            spec = await api.procedure(rem.id);
          } catch (_) {}
          if (mode === 'live') {
            const confirmed = await confirmActionModal({
              title: (spec && spec.title) || rem.title,
              summary: (spec && spec.description) || rem.hint,
              riskNotes: (spec && spec.risk_notes) || [],
              requiresAdmin: rem.requiresAdmin,
            });
            if (!confirmed) return;
          }
          runFixBtn.disabled = true;
          runFixBtn.textContent = 'Aplicando e re-verificando…';
          try {
            const fixExec = await runSingleProcedure(rem.id, {}, mode, true);
            toast('Ação executada. Re-verificando o problema…', 'success');
            await startScenario(scenario, fixExec);
          } catch (err) {
            runFixBtn.disabled = false;
            runFixBtn.textContent = rem.title;
            toast(`Falha na ação: ${err.message}`, 'error');
          }
        },
      });

      remediationBlock = h('div', { class: 'remediation-box' }, [
        h('div', { class: 'remediation-box-text' }, [
          h('strong', { text: `Ação rápida disponível: ${rem.title}` }),
          h('span', { text: rem.hint }),
        ]),
        runFixBtn,
      ]);
    }

    // Tabelas técnicas completas recolhidas para N2/N3
    const techDetails = h('details', { class: 'accordion', style: 'margin-top:14px' }, [
      h('summary', { text: 'Tabelas técnicas completas (N2 / N3)' }),
      h(
        'div',
        { style: 'margin-top:10px' },
        executions.map((ex) =>
          h('div', { style: 'margin-bottom:14px' }, [
            h('div', { style: 'display:flex; justify-content:space-between; align-items:center;' }, [
              h('strong', { text: ex.procedure_title }),
              h('a', { href: `#/report/${ex.id}`, text: 'Abrir relatório individual →', style: 'font-size:12px' }),
            ]),
            renderStepResults(ex.steps),
          ]),
        ),
      ),
    ]);

    const aiExplainBox = h('div', { style: 'margin-bottom:12px;' });

    const leftCol = card(`Resultado — ${scenario.title}`, [
      scenario.planMeta
        ? h('p', {
            style: 'margin-top:0; font-size:12.5px; color:var(--text-muted);',
            text: `Plano (${scenario.planMeta.source === 'llm' ? `IA: ${scenario.planMeta.model}` : 'Regras locais'}): ${scenario.planMeta.rationale}`,
          })
        : null,
      banner,
      aiExplainBox,
      fixExecution
        ? h('p', {
            class: 'loading',
            text: `Última ação aplicada: ${fixExecution.procedure_title} (${(fixExecution.steps[0] && fixExecution.steps[0].message) || fixExecution.outcome}). Resultados abaixo já foram re-verificados.`,
          })
        : null,
      findingNodes,
      remediationBlock,
      okAccordion,
      techDetails,
    ]);

    // Coluna direita: texto pronto do chamado (o produto final do atendimento)
    const ticketText = buildTicketSummary({
      symptom: symptomInput.value,
      scenario,
      executions,
      fixExecution,
      hostInfo,
    });
    const ticketArea = h('textarea', {
      class: 'ticket-textarea',
      'aria-label': 'Texto pronto para colar no chamado',
    });
    ticketArea.value = ticketText;
    let userEditedTicket = false;
    ticketArea.addEventListener('input', () => {
      userEditedTicket = true;
    });

    const aiStatusTag = h('span', { class: 'badge muted', text: 'Gerado das evidências' });

    // Se houver provedor LLM ativo, sintetiza explicação + texto do chamado sem bloquear a tela
    if (aiInfo && aiInfo.provider !== 'none' && executions.length) {
      aiStatusTag.textContent = `Sintetizando com ${aiInfo.model}…`;
      api
        .aiExplain(symptomInput.value || scenario.title, executions.map((e) => e.id))
        .then((exp) => {
          const isLlm = exp.source === 'llm';
          aiStatusTag.textContent = isLlm ? `Redigido por IA (${exp.model})` : 'Regras locais (fallback)';
          aiStatusTag.className = isLlm ? 'badge info' : 'badge muted';
          clear(aiExplainBox);
          aiExplainBox.append(
            h('div', { class: 'finding-item tone-unknown' }, [
              h('div', { class: 'finding-head' }, [
                h('span', { class: 'finding-title', text: 'Análise do assistente (baseada nas evidências)' }),
                h('span', { class: 'badge info', text: isLlm ? exp.model : 'fallback seguro' }),
              ]),
              h('p', { class: 'finding-msg', text: exp.root_cause }),
              (exp.next_steps || []).length
                ? h('ul', { class: 'detail-list', style: 'margin-top:6px' }, exp.next_steps.map((s) => h('li', { text: s })))
                : null,
            ]),
          );
          if (isLlm && exp.ticket_text && !userEditedTicket) {
            ticketArea.value = exp.ticket_text;
          }
        })
        .catch(() => {
          aiStatusTag.textContent = 'Gerado das evidências';
        });
    }

    const rightCol = card(
      'Texto pronto para o chamado',
      [
      h('p', {
        class: 'loading',
        style: 'margin-top:0',
        text: 'Revise ou edite se quiser e cole direto no sistema de chamados (GLPI, Milvus, ServiceNow, e-mail).',
      }),
      ticketArea,
      h('div', { class: 'report-actions' }, [
        h('button', {
          type: 'button',
          class: 'primary',
          text: 'Copiar para o chamado',
          onclick: async () => {
            const ok = await copyToClipboard(ticketArea.value);
            toast(ok ? 'Texto copiado para a área de transferência.' : 'Não foi possível copiar.', ok ? 'success' : 'error');
          },
        }),
        h('button', {
          type: 'button',
          text: 'Baixar .txt',
          onclick: () => {
            const blob = new Blob([ticketArea.value], { type: 'text/plain;charset=utf-8' });
            downloadBlob(blob, `chamado-${scenario.id}.txt`);
          },
        }),
      ]),
    ],
      aiStatusTag,
    );

    workspace.append(h('div', { class: 'triage-layout' }, [leftCol, rightCol]));
  }
}

export const renderDashboard = renderTriage;

// ----------------------------------------------------------------- Caixa de ferramentas (Toolbox)
export async function renderToolbox(root) {
  clear(root);

  let demoMode = false;
  const demoCheck = h('input', {
    type: 'checkbox',
    onchange: (e) => {
      demoMode = e.target.checked;
    },
  });
  const modeSwitch = h('label', { class: 'mode-toggle' }, [demoCheck, 'Executar com dados simulados']);

  root.append(
    pageHeader(
      'Caixa de ferramentas corporativa',
      'Ações rápidas e seguras de 1 clique (com confirmação obrigatória e registro na trilha de auditoria).',
      modeSwitch,
    ),
  );

  const outputCard = h('div', {});
  const groups = ['Desempenho & Disco', 'Rede, Domínio & Identidade', 'Impressão Corporativa'];

  groups.forEach((groupName) => {
    const items = TOOLBOX_ACTIONS.filter((a) => a.group === groupName);
    root.append(
      h('div', { class: 'section-heading' }, [
        h('h2', { text: groupName }),
        h('span', { text: `${items.length} ferramenta(s)` }),
      ]),
    );

    root.append(
      h(
        'div',
        { class: 'quick-actions-grid' },
        items.map((act) => {
          const statusLine = h('small', { style: 'color:var(--text-muted)', text: '' });
          const btn = h('button', {
            type: 'button',
            class: 'primary small',
            text: act.shortLabel || 'Executar',
            onclick: async () => {
              btn.disabled = true;
              btn.textContent = 'Executando…';
              try {
                const exec = await executeToolboxAction(act, demoMode ? 'demo' : 'live');
                if (exec) {
                  const st = (exec.steps && exec.steps[0]) || {};
                  statusLine.textContent = st.message || 'Concluído.';
                  clear(outputCard);
                  outputCard.append(
                    card(`Última ação executada — ${act.title}`, [
                      renderStepResults(exec.steps),
                      h('div', { class: 'report-actions' }, [
                        h('a', { class: 'btn small', href: `#/report/${exec.id}`, text: 'Gerar texto para o chamado →' }),
                      ]),
                    ]),
                  );
                }
              } catch (err) {
                toast(`Erro: ${err.message}`, 'error');
              } finally {
                btn.disabled = false;
                btn.textContent = act.shortLabel || 'Executar';
              }
            },
          });

          return h('div', { class: 'quick-action-tile' }, [
            h('div', { class: 'quick-action-head' }, [
              svgIcon(act.iconPaths),
              h('div', {}, [
                h('p', { class: 'quick-action-title', text: act.title }),
                h('p', { class: 'quick-action-desc', text: act.hint }),
              ]),
            ]),
            statusLine,
            h('div', { class: 'quick-action-foot' }, [
              act.requiresAdmin
                ? h('span', { class: 'badge warn', text: 'Requer Admin' })
                : h('span', { class: 'badge ok', text: 'Privilégio de usuário' }),
              btn,
            ]),
          ]);
        }),
      ),
    );
  });

  root.append(outputCard);
}

// ----------------------------------------------------------------- catálogo
export async function renderCatalog(root) {
  clear(root);
  root.append(
    pageHeader(
      'Verificações e ações individuais',
      'Execute um diagnóstico ou ação de manutenção isolada quando já souber o que quer checar.',
    ),
  );

  let data;
  try {
    data = await api.procedures();
  } catch (error) {
    root.append(emptyState(`Não foi possível carregar o catálogo: ${error.message}`));
    return;
  }

  let search = '';
  let kindFilter = 'all';
  const container = h('div', {});

  function renderList() {
    const norm = search.trim().toLowerCase();
    const filtered = data.procedures.filter((spec) => {
      const kindOk =
        kindFilter === 'all' ||
        (kindFilter === 'readonly' && spec.read_only) ||
        (kindFilter === 'modifying' && !spec.read_only);
      const textOk =
        !norm ||
        spec.title.toLowerCase().includes(norm) ||
        spec.summary.toLowerCase().includes(norm) ||
        spec.category.toLowerCase().includes(norm) ||
        spec.tags.some((t) => t.toLowerCase().includes(norm));
      return kindOk && textOk;
    });

    clear(container);
    if (!filtered.length) {
      container.append(emptyState('Nenhum item corresponde à busca.'));
      return;
    }

    const readOnly = filtered.filter((s) => s.read_only);
    const modifying = filtered.filter((s) => !s.read_only);

    const drawGroup = (title, items) => {
      if (!items.length) return;
      container.append(h('h2', { style: 'font-size:15px; margin: 14px 0 10px;', text: title }));
      container.append(
        h(
          'div',
          { class: 'catalog-grid' },
          items.map((spec) =>
            h('article', { class: 'proc-card' }, [
              h('div', { style: 'display:flex; justify-content:space-between; gap:8px; align-items:flex-start;' }, [
                h('h3', { text: spec.title }),
                h('span', { class: 'badge muted', text: spec.category }),
              ]),
              h('p', { text: spec.summary }),
              procedureBadges(spec),
              h('div', { style: 'display:flex; justify-content:space-between; align-items:center; margin-top:6px;' }, [
                h('small', { style: 'color:var(--text-muted)', text: `${spec.steps.length} etapa(s)` }),
                h('a', { class: 'btn small', href: `#/catalog/${encodeURIComponent(spec.id)}`, text: 'Abrir →' }),
              ]),
            ]),
          ),
        ),
      );
    };

    drawGroup('Diagnósticos (somente leitura)', readOnly);
    drawGroup('Ações de manutenção (alteram o sistema com confirmação)', modifying);
  }

  const searchInput = h('input', {
    type: 'search',
    placeholder: 'Buscar por nome, categoria ou palavra-chave…',
    'aria-label': 'Buscar verificações',
    style: 'min-width:260px',
    oninput: (e) => {
      search = e.target.value;
      renderList();
    },
  });

  const selectKind = h(
    'select',
    {
      'aria-label': 'Filtrar por tipo',
      onchange: (e) => {
        kindFilter = e.target.value;
        renderList();
      },
    },
    [
      h('option', { value: 'all', text: 'Todos os tipos' }),
      h('option', { value: 'readonly', text: 'Apenas diagnósticos (leitura)' }),
      h('option', { value: 'modifying', text: 'Apenas ações de manutenção' }),
    ],
  );

  root.append(h('div', { class: 'filters-bar' }, [searchInput, selectKind]));
  root.append(container);
  renderList();
}

// ------------------------------------------------------- detalhe do procedimento
export async function renderProcedureDetail(root, procedureId) {
  clear(root);
  root.append(pageHeader('Carregando…', ''));

  let spec;
  try {
    spec = await api.procedure(procedureId);
  } catch (error) {
    clear(root);
    root.append(pageHeader('Verificação não encontrada', error.message));
    return;
  }

  clear(root);
  root.append(
    h('div', { class: 'breadcrumb' }, [
      h('a', { href: '#/catalog', text: 'Verificações e ações' }),
      ' / ',
      spec.title,
    ]),
  );
  root.append(pageHeader(spec.title, spec.summary, procedureBadges(spec)));

  const paramsForm = h('div', {});
  spec.params.forEach((param) => {
    if (param.type === 'boolean') {
      const input = h('input', { type: 'checkbox', id: `param-${param.name}` });
      if (param.default) input.checked = true;
      paramsForm.append(
        h('div', { class: 'field check-field' }, [
          input,
          h('div', {}, [
            h('label', { for: `param-${param.name}`, text: param.label }),
            param.help_text ? h('small', { text: param.help_text }) : null,
          ]),
        ]),
      );
      return;
    }
    const input =
      param.type === 'enum'
        ? h('select', { id: `param-${param.name}` }, param.choices.map((c) => h('option', { value: c, text: c })))
        : h('input', { type: 'text', id: `param-${param.name}`, value: param.default ?? '' });
    paramsForm.append(
      h('div', { class: 'field' }, [
        h('label', { for: `param-${param.name}`, text: param.label }),
        input,
        param.help_text ? h('small', { text: param.help_text }) : null,
      ]),
    );
  });

  const demoCheck = h('input', { type: 'checkbox', id: 'proc-demo-mode' });
  const demoToggle = h('label', { class: 'mode-toggle' }, [demoCheck, 'Executar com dados simulados']);

  const resultsContainer = h('div', { id: 'exec-results' });

  function collectParams() {
    const values = {};
    spec.params.forEach((param) => {
      const element = document.getElementById(`param-${param.name}`);
      if (!element) return;
      if (param.type === 'boolean') {
        values[param.name] = element.checked;
      } else if (param.type === 'integer') {
        values[param.name] = element.value === '' ? null : Number(element.value);
      } else {
        values[param.name] = element.value;
      }
    });
    return values;
  }

  const runButton = h('button', {
    class: 'primary',
    type: 'button',
    text: spec.read_only ? 'Executar verificação' : 'Executar ação',
    onclick: async () => {
      const mode = demoCheck.checked ? 'demo' : 'live';
      const isModifying = spec.capability === 'modifying';
      if (isModifying && mode === 'live') {
        const confirmed = await confirmActionModal({
          title: spec.title,
          summary: spec.description,
          riskNotes: spec.risk_notes || [],
          requiresAdmin: spec.privilege === 'elevated',
        });
        if (!confirmed) return;
      }

      clear(resultsContainer);
      resultsContainer.append(card('Em execução', h('p', { class: 'loading', text: 'Coletando informações…' })));
      runButton.disabled = true;
      try {
        const execution = await runSingleProcedure(spec.id, collectParams(), mode, isModifying);
        clear(resultsContainer);
        resultsContainer.append(
          card('Resultado', [
            h('div', { class: 'badge-row', style: 'margin-bottom:10px' }, [
              executionStatusBadge(execution.status),
              outcomeBadge(execution.outcome),
              execution.mode === 'demo'
                ? h('span', { class: 'badge info', text: 'Simulado' })
                : h('span', { class: 'badge muted', text: 'Dados reais' }),
            ]),
            renderStepResults(execution.steps),
            h('div', { class: 'report-actions' }, [
              h('a', { class: 'btn primary', href: `#/report/${execution.id}`, text: 'Abrir relatório para o chamado' }),
            ]),
          ]),
        );
        toast('Concluído.', 'success');
      } catch (error) {
        clear(resultsContainer);
        resultsContainer.append(card('Falha', emptyState(error.message)));
        toast(`Falha ao executar: ${error.message}`, 'error');
      } finally {
        runButton.disabled = false;
      }
    },
  });

  root.append(
    card('Execução', [
      h('p', { style: 'margin-top:0', text: spec.description }),
      spec.params.length ? paramsForm : null,
      h('div', { style: 'display:flex; flex-wrap:wrap; align-items:center; gap:14px; margin-top:10px;' }, [
        runButton,
        demoToggle,
      ]),
    ]),
  );

  root.append(resultsContainer);

  root.append(
    h('details', { class: 'accordion' }, [
      h('summary', { text: 'Detalhes técnicos (etapas, pré-requisitos e observações de risco)' }),
      h('div', { class: 'detail-grid', style: 'margin-top:12px' }, [
        card(
          'Etapas executadas',
          h(
            'ol',
            { class: 'steps-list' },
            spec.steps.map((step) =>
              h('li', {}, [
                h('div', { class: 'step-title', text: step.title }),
                h('div', { class: 'step-desc', text: step.description }),
              ]),
            ),
          ),
        ),
        card('Segurança e requisitos', [
          definitionList([
            ['Identificador', h('code', { text: spec.id })],
            ['Categoria', spec.category],
            ['Versão', spec.version],
          ]),
          h('h4', { style: 'margin:12px 0 6px; font-size:12.5px;', text: 'Observações' }),
          h('ul', { class: 'detail-list' }, (spec.risk_notes || []).map((item) => h('li', { text: item }))),
        ]),
      ]),
    ]),
  );
}

// ------------------------------------------------------------------ histórico
export async function renderHistory(root) {
  clear(root);
  root.append(pageHeader('Histórico de execuções', 'Consulte atendimentos anteriores e reabra qualquer relatório.'));

  const tableContainer = h('div', {});
  const state = { query: '', outcome: '', mode: '' };

  async function refresh() {
    clear(tableContainer);
    tableContainer.append(h('p', { class: 'loading', text: 'Carregando histórico…' }));
    let data;
    try {
      data = await api.executions({
        query: state.query,
        outcome: state.outcome,
        mode: state.mode,
        limit: 100,
      });
    } catch (error) {
      clear(tableContainer);
      tableContainer.append(emptyState(`Não foi possível carregar o histórico: ${error.message}`));
      return;
    }

    clear(tableContainer);
    if (!data.executions.length) {
      tableContainer.append(card(null, emptyState('Nenhuma execução encontrada.')));
      return;
    }

    tableContainer.append(
      card(null, [
        h('div', { class: 'table-wrap' }, [
          h('table', {}, [
            h('thead', {}, h('tr', {}, [
              h('th', { scope: 'col', text: 'Data e hora' }),
              h('th', { scope: 'col', text: 'Verificação / Ação' }),
              h('th', { scope: 'col', text: 'Resultado' }),
              h('th', { scope: 'col', text: 'Origem' }),
              h('th', { scope: 'col', text: 'Duração' }),
              h('th', { scope: 'col', text: '' }),
            ])),
            h(
              'tbody',
              {},
              data.executions.map((item) =>
                h('tr', {}, [
                  h('td', { text: formatDateTime(item.started_at) }),
                  h('td', {}, [
                    h('a', { href: `#/history/${item.id}`, text: item.procedure_title }),
                    item.summary ? h('div', { style: 'font-size:12px; color:var(--text-muted)', text: item.summary }) : null,
                  ]),
                  h('td', {}, outcomeBadge(item.outcome)),
                  h('td', { text: item.mode === 'demo' ? 'Simulado' : 'Real' }),
                  h('td', { text: formatDuration(item.duration_ms) }),
                  h('td', {}, h('a', { href: `#/report/${item.id}`, text: 'Relatório' })),
                ]),
              ),
            ),
          ]),
        ]),
      ]),
    );
  }

  const searchInput = h('input', {
    type: 'search',
    placeholder: 'Buscar por nome ou resumo…',
    'aria-label': 'Buscar no histórico',
    style: 'min-width:240px',
    oninput: (event) => {
      state.query = event.target.value;
      window.clearTimeout(searchInput._timer);
      searchInput._timer = window.setTimeout(refresh, 250);
    },
  });

  const outcomeFilter = h(
    'select',
    {
      'aria-label': 'Filtrar por resultado',
      onchange: (event) => {
        state.outcome = event.target.value;
        refresh();
      },
    },
    [
      h('option', { value: '', text: 'Todos os resultados' }),
      h('option', { value: 'issues_found', text: 'Com problema identificado' }),
      h('option', { value: 'healthy', text: 'Tudo certo' }),
      h('option', { value: 'inconclusive', text: 'Verificação parcial' }),
    ],
  );

  const modeFilter = h(
    'select',
    {
      'aria-label': 'Filtrar por origem',
      onchange: (event) => {
        state.mode = event.target.value;
        refresh();
      },
    },
    [
      h('option', { value: '', text: 'Dados reais e simulados' }),
      h('option', { value: 'live', text: 'Apenas dados reais' }),
      h('option', { value: 'demo', text: 'Apenas simulados' }),
    ],
  );

  root.append(h('div', { class: 'filters-bar' }, [searchInput, outcomeFilter, modeFilter]));
  root.append(tableContainer);
  await refresh();
}

// ------------------------------------------------------------ detalhe da execução
export async function renderExecutionDetail(root, executionId) {
  clear(root);
  root.append(pageHeader('Carregando execução…', ''));

  let execution;
  try {
    execution = await api.execution(executionId);
  } catch (error) {
    clear(root);
    root.append(pageHeader('Execução não encontrada', error.message));
    return;
  }

  clear(root);
  root.append(
    h('div', { class: 'breadcrumb' }, [h('a', { href: '#/history', text: 'Histórico' }), ' / ', execution.procedure_title]),
  );
  root.append(
    pageHeader(
      execution.procedure_title,
      execution.summary || '',
      h('a', { class: 'btn primary', href: `#/report/${execution.id}`, text: 'Abrir relatório para o chamado' }),
    ),
  );

  root.append(
    card('Resumo da execução', [
      h('div', { class: 'badge-row', style: 'margin-bottom:12px' }, [
        executionStatusBadge(execution.status),
        outcomeBadge(execution.outcome),
        execution.mode === 'demo'
          ? h('span', { class: 'badge info', text: 'Dados simulados' })
          : h('span', { class: 'badge muted', text: 'Dados reais' }),
      ]),
      definitionList(
        [
          ['Início', formatDateTime(execution.started_at)],
          ['Duração', formatDuration(execution.duration_ms)],
          ['Procedimento', h('code', { text: `${execution.procedure_id} v${execution.procedure_version}` })],
          ['Confirmação de alteração', execution.approval_granted ? 'Sim' : 'Não aplicável'],
          ['Identificador', h('code', { text: execution.id })],
          execution.error ? ['Erro', execution.error] : null,
        ].filter(Boolean),
      ),
    ]),
  );

  root.append(card('Etapas verificadas', renderStepResults(execution.steps)));
}

// ------------------------------------------------------------------ relatório
export async function renderReport(root, executionId) {
  clear(root);
  root.append(pageHeader('Carregando relatório…', ''));

  let report;
  try {
    report = await api.report(executionId);
  } catch (error) {
    clear(root);
    root.append(pageHeader('Relatório indisponível', error.message));
    return;
  }

  clear(root);
  root.append(
    h('div', { class: 'breadcrumb' }, [h('a', { href: `#/history/${executionId}`, text: '← Voltar à execução' })]),
  );
  root.append(
    pageHeader('Relatório para o chamado', 'Copie ou edite o texto abaixo antes de colar no sistema de chamados.'),
  );

  const copyMarkdown = report.copy_markdown || report.markdown || '';
  const textarea = h('textarea', {
    id: 'report-content',
    class: 'report-editor',
    'aria-label': 'Conteúdo editável do relatório técnico',
  });
  textarea.value = copyMarkdown;

  async function download(format) {
    try {
      const edited = textarea.value !== copyMarkdown;
      const { blob, filename } = await exportReport(executionId, format, edited ? textarea.value : null);
      downloadBlob(blob, filename);
      toast('Relatório exportado.', 'success');
    } catch (error) {
      toast(`Não foi possível exportar: ${error.message}`, 'error');
    }
  }

  root.append(
    card('Texto do chamado', [
      h('div', { class: 'report-actions', style: 'margin-top:0; margin-bottom:10px;' }, [
        h('button', {
          class: 'primary',
          type: 'button',
          text: 'Copiar relatório',
          onclick: async () => {
            const ok = await copyToClipboard(textarea.value);
            toast(ok ? 'Relatório copiado.' : 'Não foi possível copiar.', ok ? 'success' : 'error');
          },
        }),
        h('button', { type: 'button', text: 'Baixar .txt', onclick: () => download('text') }),
        h('button', { type: 'button', text: 'Baixar .md', onclick: () => download('markdown') }),
      ]),
      textarea,
    ]),
  );

  const sections = (report.presentation && report.presentation.sections) || [];
  if (sections.length) {
    root.append(
      card(
        'Tabelas técnicas detalhadas',
        sections.map((section) =>
          h('div', { class: 'result-block' }, [
            h('div', { class: 'result-head' }, [
              h('span', { class: 'result-title', text: section.title }),
              statusBadge(section.status),
            ]),
            h('p', { class: 'result-message', text: section.message || '' }),
            renderTechnicalTables(section.tables),
            rawDetails(section.raw_evidence),
          ]),
        ),
      ),
    );
  }
}

// ------------------------------------------------------------------- auditoria
export async function renderAudit(root) {
  clear(root);
  root.append(
    pageHeader(
      'Trilha de auditoria',
      'Registro local de todas as verificações e confirmações de alteração executadas.',
    ),
  );

  const container = h('div', {});
  const state = { query: '' };

  async function refresh() {
    clear(container);
    container.append(h('p', { class: 'loading', text: 'Carregando registros…' }));
    let data;
    try {
      data = await api.audit({ query: state.query, limit: 200 });
    } catch (error) {
      clear(container);
      container.append(emptyState(`Não foi possível carregar a auditoria: ${error.message}`));
      return;
    }
    clear(container);
    if (!data.events.length) {
      container.append(card(null, emptyState('Nenhum evento registrado ainda.')));
      return;
    }
    container.append(
      card(null, [
        h('div', { class: 'table-wrap' }, [
          h('table', {}, [
            h('thead', {}, h('tr', {}, [
              h('th', { scope: 'col', text: 'Data e hora' }),
              h('th', { scope: 'col', text: 'Evento' }),
              h('th', { scope: 'col', text: 'Alvo' }),
              h('th', { scope: 'col', text: 'Resultado' }),
              h('th', { scope: 'col', text: 'Aprovação' }),
              h('th', { scope: 'col', text: 'Execução' }),
            ])),
            h(
              'tbody',
              {},
              data.events.map((event) =>
                h('tr', {}, [
                  h('td', { text: formatDateTime(event.occurred_at) }),
                  h('td', { text: event.action }),
                  h('td', { text: event.target || '—' }),
                  h('td', { text: event.outcome }),
                  h('td', { text: event.approval_granted ? 'Sim' : '—' }),
                  h('td', {}, [
                    event.execution_id
                      ? h('a', { href: `#/history/${event.execution_id}`, text: event.execution_id.slice(0, 8) })
                      : '—',
                  ]),
                ]),
              ),
            ),
          ]),
        ]),
      ]),
    );
  }

  const searchInput = h('input', {
    type: 'search',
    placeholder: 'Filtrar por evento ou alvo…',
    'aria-label': 'Buscar na auditoria',
    style: 'min-width:260px',
    oninput: (event) => {
      state.query = event.target.value;
      window.clearTimeout(searchInput._timer);
      searchInput._timer = window.setTimeout(refresh, 250);
    },
  });

  root.append(h('div', { class: 'filters-bar' }, [searchInput]));
  root.append(container);
  await refresh();
}

// -------------------------------------------------------------- configurações
export async function renderSettings(root) {
  clear(root);
  root.append(pageHeader('Ambiente e segurança', 'Permissões do processo atual, banco local e destinos de rede autorizados.'));

  let settings;
  let health;
  let aiCfg;
  try {
    [settings, health, aiCfg] = await Promise.all([
      api.settings(),
      api.health(),
      api.aiStatus().catch(() => ({ provider: 'none', model: 'rule-based', ollama_url: 'http://127.0.0.1:11434', has_gemini_key: false })),
    ]);
  } catch (error) {
    root.append(emptyState(`Não foi possível carregar as configurações: ${error.message}`));
    return;
  }

  // Card de configuração do Agente de IA com Guardrails
  const providerSelect = h('select', { id: 'ai-provider' }, [
    h('option', { value: 'none', text: 'Desativado — usar apenas regras determinísticas locais' }),
    h('option', { value: 'ollama', text: 'Ollama local (100% offline / LGPD)' }),
    h('option', { value: 'gemini', text: 'Google Gemini API (nuvem)' }),
  ]);
  providerSelect.value = aiCfg.provider || 'none';

  const modelInput = h('input', {
    type: 'text',
    id: 'ai-model',
    placeholder: 'Vazio = padrão (gemini-2.5-flash ou qwen2.5:7b)',
    value: aiCfg.provider === 'none' ? '' : aiCfg.model || '',
  });

  const ollamaInput = h('input', {
    type: 'text',
    id: 'ai-ollama-url',
    value: aiCfg.ollama_url || 'http://127.0.0.1:11434',
  });

  const geminiKeyInput = h('input', {
    type: 'password',
    id: 'ai-gemini-key',
    placeholder: aiCfg.has_gemini_key ? 'Chave já configurada (preencha apenas para substituir)' : 'Cole sua GEMINI_API_KEY',
    style: 'padding:7px 10px; border-radius:6px; border:1px solid var(--border-strong); background:var(--surface); color:var(--text);',
  });

  const saveAiBtn = h('button', {
    type: 'button',
    class: 'primary',
    text: 'Salvar assistente de IA',
    onclick: async () => {
      saveAiBtn.disabled = true;
      try {
        const body = {
          provider: providerSelect.value,
          model: modelInput.value.trim(),
          ollama_url: ollamaInput.value.trim() || 'http://127.0.0.1:11434',
        };
        if (geminiKeyInput.value.trim()) {
          body.gemini_api_key = geminiKeyInput.value.trim();
        }
        const saved = await api.aiSaveConfig(body);
        geminiKeyInput.value = '';
        geminiKeyInput.placeholder = saved.has_gemini_key
          ? 'Chave já configurada (preencha apenas para substituir)'
          : 'Cole sua GEMINI_API_KEY';
        toast(`Assistente atualizado (${saved.provider} / ${saved.model}).`, 'success');
      } catch (err) {
        toast(`Erro ao salvar configuração de IA: ${err.message}`, 'error');
      } finally {
        saveAiBtn.disabled = false;
      }
    },
  });

  root.append(
    card('Assistente de IA com guardrails (opcional)', [
      h('p', {
        class: 'loading',
        style: 'margin-top:0',
        text: 'Quando ativo, o modelo escolhe apenas diagnósticos somente leitura do catálogo e explica as evidências coletadas. Ele nunca executa comandos arbitrários e faz fallback automático se estiver offline.',
      }),
      h('div', { class: 'detail-grid' }, [
        h('div', {}, [
          h('div', { class: 'field' }, [h('label', { for: 'ai-provider', text: 'Modo do assistente' }), providerSelect]),
          h('div', { class: 'field' }, [h('label', { for: 'ai-model', text: 'Modelo (opcional)' }), modelInput]),
        ]),
        h('div', {}, [
          h('div', { class: 'field' }, [h('label', { for: 'ai-ollama-url', text: 'Endereço do Ollama local' }), ollamaInput]),
          h('div', { class: 'field' }, [h('label', { for: 'ai-gemini-key', text: 'Chave Gemini API (salva apenas localmente)' }), geminiKeyInput]),
        ]),
      ]),
      h('div', { class: 'report-actions' }, [saveAiBtn]),
    ]),
  );

  root.append(
    h('div', { class: 'detail-grid' }, [
      card('Ambiente de execução', [
        definitionList([
          ['Privilégio atual', settings.privilege.is_admin ? 'Administrador' : 'Usuário padrão'],
          ['PowerShell', health.powershell_available ? 'Disponível' : 'Não encontrado'],
          ['Janela nativa', settings.desktop && settings.desktop.available ? `Ativa (${settings.desktop.backend})` : 'Navegador local'],
          ['Versão', health.version],
          ['Sistema', health.platform],
          ['Banco SQLite', h('code', { text: settings.settings.database_path })],
        ]),
        h('p', { class: 'loading', text: settings.privilege.description }),
      ]),
      card('Destinos autorizados para testes de rede', [
        definitionList([
          ['Arquivo', h('code', { text: (settings.allowlist && settings.allowlist.path) || '—' })],
          ['Destinos cadastrados', String(((settings.allowlist && settings.allowlist.targets) || []).length)],
        ]),
        h(
          'ul',
          { class: 'detail-list', style: 'margin-top:10px' },
          ((settings.allowlist && settings.allowlist.targets) || []).length
            ? settings.allowlist.targets.map((alvo) =>
                h('li', {
                  text: `${alvo.host} (portas: ${(alvo.ports || []).join(', ') || '—'}; ping: ${alvo.ping ? 'sim' : 'não'})`,
                }),
              )
            : [h('li', { text: 'Apenas localhost e gateway padrão (adicione destinos com: deskguard targets add <host>).' })],
        ),
      ]),
    ]),
  );

  root.append(
    card('Controles de segurança ativos', [
      h('ul', { class: 'detail-list' }, [
        h('li', { text: 'Execução 100% local em 127.0.0.1 com proteção contra DNS rebinding (validação de Host) e token anti-CSRF.' }),
        h('li', { text: 'Sem execução de comandos arbitrários: somente procedimentos do catálogo, com parâmetros validados.' }),
        h('li', { text: 'Ações que alteram o sistema exigem confirmação explícita e ficam registradas na auditoria.' }),
        h('li', { text: 'Interface servida localmente sem scripts ou fontes externas (funciona offline).' }),
      ]),
    ]),
  );
}
