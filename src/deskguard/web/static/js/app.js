// Roteador da interface do DeskGuard (roteamento por hash).

import { api } from './api.js';
import { h, toast } from './ui.js';
import {
  renderAudit,
  renderCatalog,
  renderExecutionDetail,
  renderHistory,
  renderProcedureDetail,
  renderReport,
  renderSettings,
  renderToolbox,
  renderTriage,
} from './views.js';

const root = document.getElementById('app');

const NAV_MAP = {
  triage: 'triage',
  dashboard: 'triage',
  toolbox: 'toolbox',
  catalog: 'catalog',
  history: 'history',
  report: 'history',
  audit: 'audit',
  settings: 'settings',
};

function initTheme() {
  const saved = window.localStorage.getItem('deskguard-theme');
  const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  const initial = saved || (prefersDark ? 'dark' : 'light');
  document.documentElement.dataset.theme = initial;

  const btn = document.getElementById('theme-toggle');
  if (btn) {
    const updateLabel = () => {
      const dark = document.documentElement.dataset.theme === 'dark';
      const label = dark ? 'Mudar para tema claro' : 'Mudar para tema escuro';
      btn.setAttribute('title', label);
      btn.setAttribute('aria-label', label);
    };
    updateLabel();
    btn.addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      window.localStorage.setItem('deskguard-theme', next);
      updateLabel();
    });
  }
}

function parseHash() {
  const raw = window.location.hash.replace(/^#\/?/, '');
  const [path] = raw.split('?');
  const parts = path.split('/').filter(Boolean);
  return { parts, raw };
}

function markActiveNav(section) {
  document.querySelectorAll('.nav a').forEach((link) => {
    const route = link.dataset.route;
    if (route === section) {
      link.setAttribute('aria-current', 'page');
    } else {
      link.removeAttribute('aria-current');
    }
  });
}

async function router() {
  const { parts } = parseHash();
  const [section, argument] = parts;

  if (!section) {
    window.location.hash = '#/triage';
    return;
  }

  markActiveNav(NAV_MAP[section] || section);
  root.replaceChildren(h('p', { class: 'loading', text: 'Carregando…' }));

  try {
    if (section === 'triage' || section === 'dashboard') {
      await renderTriage(root);
    } else if (section === 'toolbox') {
      await renderToolbox(root);
    } else if (section === 'catalog' && argument) {
      await renderProcedureDetail(root, decodeURIComponent(argument));
    } else if (section === 'catalog') {
      await renderCatalog(root);
    } else if (section === 'history' && argument) {
      await renderExecutionDetail(root, decodeURIComponent(argument));
    } else if (section === 'history') {
      await renderHistory(root);
    } else if (section === 'report' && argument) {
      await renderReport(root, decodeURIComponent(argument));
    } else if (section === 'audit') {
      await renderAudit(root);
    } else if (section === 'settings') {
      await renderSettings(root);
    } else {
      await renderTriage(root);
    }
  } catch (error) {
    root.replaceChildren(
      h('div', { class: 'card' }, [
        h('h2', { text: 'Erro ao carregar a tela' }),
        h('p', { text: error.message }),
      ]),
    );
    toast(`Erro ao carregar a tela: ${error.message}`, 'error');
  }
}

async function bootstrap() {
  initTheme();
  try {
    const health = await api.health();
    const version = document.getElementById('app-version');
    if (version) version.textContent = health.version;
  } catch (error) {
    toast(`Não foi possível falar com a API local: ${error.message}`, 'error');
  }
  window.addEventListener('hashchange', router);
  await router();
}

bootstrap();
