"""Motor de triagem e explicação com guardrails rígidos sobre o catálogo."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from deskguard.ai.providers import AIConfig, JSONGenerator, LLMProviderError, build_provider
from deskguard.domain.spec import ProcedureSpec

# Padrões de comandos perigosos que nunca devem aparecer como sugestão livre de IA.
_FORBIDDEN_COMMAND_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(rm\s+-rf|del\s+/[fqs]|format\s+[a-z]:|rd\s+/s)\b", re.IGNORECASE),
    re.compile(r"\b(reg\s+delete|bcdedit|cipher\s+/w|Invoke-Expression|iex\s)\b", re.IGNORECASE),
    re.compile(r"\b(Stop-Service\s+-Force|Remove-Item\s+.*-Recurse)\b", re.IGNORECASE),
    re.compile(r"\b(net\s+user\s+.*\/add|net\s+localgroup\s+administrators)\b", re.IGNORECASE),
)

_SENSITIVE_KEY_WORDS = ("password", "secret", "token", "api_key", "credential")

# Playbooks determinísticos baseados nos incidentes reais de Service Desk.
_PLAYBOOKS: tuple[dict[str, Any], ...] = (
    {
        "id": "printer",
        "title": "Impressora sem funcionar",
        "keywords": ("impressora", "imprimir", "impressão", "impressao", "papel", "fila", "spooler", "toner", "scanner"),
        "procedures": ["printers.status", "services.status"],
        "remediation": "maintenance.restart_spooler",
        "rationale": "Verificar estado físico/erros das impressoras, trabalhos presos na fila e se o serviço Print Spooler está ativo.",
    },
    {
        "id": "ad_shares",
        "title": "Pastas de rede, conta AD, SSO ou certificados",
        "keywords": (
            "pasta",
            "pastas",
            "mapeada",
            "mapeamento",
            "compartilhamento",
            "compartilhada",
            "smb",
            "acesso negado",
            "conta",
            "bloqueada",
            "bloqueio",
            "senha",
            "expirada",
            "domínio",
            "dominio",
            "active directory",
            "ad",
            "sso",
            "entra",
            "gpo",
            "kerberos",
            "certificado",
            "token",
            "e-cpf",
            "e-cnpj",
            "logon",
            "login",
            "\\\\",
        ),
        "procedures": ["ad.self_status", "corporate.workspace", "network.configuration"],
        "remediation": "maintenance.purge_kerberos",
        "rationale": "Cruzar conta AD/confiança do domínio com unidades SMB mapeadas, token SSO/Entra ID, relógio Kerberos e certificados.",
    },
    {
        "id": "internet",
        "title": "Internet, VPN ou proxy sem funcionar",
        "keywords": ("internet", "rede", "wifi", "wi-fi", "cabo", "dns", "site", "navegar", "conexão", "conexao", "offline", "ping", "gateway", "ip", "vpn", "proxy", "https"),
        "procedures": ["network.configuration", "network.connectivity", "corporate.workspace", "services.status"],
        "remediation": "maintenance.flush_dns",
        "rationale": "Validar adaptadores, IP/gateway, DNS, proxy/VPN ativa, sincronia de horário HTTPS e serviços DNS/DHCP/WLAN.",
    },
    {
        "id": "app_crash",
        "title": "Aplicativo fechando, erro crítico ou pós-update",
        "keywords": ("fechando", "fecha sozinho", "crash", "parou de funcionar", "outlook", "teams", "erp", "tela azul", "bsod", "desligou", "update", "atualização", "atualizacao", "boot"),
        "procedures": ["system.stability", "performance.resources", "services.status"],
        "remediation": "maintenance.optimize_memory",
        "rationale": "Inspecionar crashes nas últimas 72h no Event Viewer, reinício pendente do Windows Update, carga de inicialização e RAM.",
    },
    {
        "id": "slow_pc",
        "title": "Computador lento ou travando",
        "keywords": ("lento", "lentidão", "lentidao", "travando", "trava", "congelando", "memória", "memoria", "ram", "cpu", "disco", "cheio", "espaço", "espaco", "demorando"),
        "procedures": ["performance.resources", "system.stability", "services.status"],
        "remediation": "maintenance.clean_temp_files",
        "rationale": "Medir saturação de RAM/CPU, processos pesados, dias sem reiniciar, programas abrindo no boot, reinício pendente e disco.",
    },
    {
        "id": "security",
        "title": "Verificação de segurança do endpoint",
        "keywords": ("antivírus", "antivirus", "defender", "firewall", "bitlocker", "segurança", "seguranca", "rdp", "auditoria", "vírus", "virus"),
        "procedures": ["security.audit", "corporate.workspace", "system.overview"],
        "remediation": None,
        "rationale": "Auditar perfis de firewall, antivírus ativo, UAC, BitLocker, RDP, certificados digitais e conta convidado.",
    },
)

_DEFAULT_PLAYBOOK: dict[str, Any] = {
    "id": "general",
    "title": "Check-up completo da estação",
    "procedures": ["system.overview", "performance.resources", "system.stability", "corporate.workspace"],
    "remediation": None,
    "rationale": "Coletar inventário, saúde de RAM/disco, estabilidade/crashes e ambiente corporativo (SMB/SSO/VPN) em uma só passada.",
}


@dataclass(frozen=True, slots=True)
class AITriagePlan:
    """Plano de diagnóstico validado contra o catálogo fechado."""

    symptom: str
    intent_title: str
    procedures: list[str]
    suggested_remediation: str | None
    rationale: str
    source: str  # "llm" | "rule_fallback"
    provider: str
    model: str
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "symptom": self.symptom,
            "intent_title": self.intent_title,
            "procedures": list(self.procedures),
            "suggested_remediation": self.suggested_remediation,
            "rationale": self.rationale,
            "source": self.source,
            "provider": self.provider,
            "model": self.model,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class AIExplanation:
    """Explicação pós-coleta e texto do chamado baseados apenas nas evidências reais."""

    headline: str
    root_cause: str
    next_steps: list[str]
    suggested_remediation: str | None
    ticket_text: str
    source: str  # "llm" | "rule_fallback"
    provider: str
    model: str
    guardrail_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "headline": self.headline,
            "root_cause": self.root_cause,
            "next_steps": list(self.next_steps),
            "suggested_remediation": self.suggested_remediation,
            "ticket_text": self.ticket_text,
            "source": self.source,
            "provider": self.provider,
            "model": self.model,
            "guardrail_notes": list(self.guardrail_notes),
        }


def sanitize_text_guardrail(text: str) -> tuple[str, bool]:
    """Remove trechos que sugiram comandos destrutivos de shell."""
    cleaned = (text or "").strip()
    triggered = False
    for pattern in _FORBIDDEN_COMMAND_PATTERNS:
        if pattern.search(cleaned):
            cleaned = pattern.sub("[comando bloqueado pelo guardrail]", cleaned)
            triggered = True
    return cleaned, triggered


def redact_evidence(value: Any, *, depth: int = 0) -> Any:
    """Minimiza e redige evidências antes de enviá-las a qualquer provedor LLM."""
    if depth > 3:
        return "…"
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:20]:
            key_str = str(k)
            if any(word in key_str.lower() for word in _SENSITIVE_KEY_WORDS) and not isinstance(v, bool):
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = redact_evidence(v, depth=depth + 1)
        return out
    if isinstance(value, list):
        return [redact_evidence(item, depth=depth + 1) for item in value[:8]]
    if isinstance(value, str) and len(value) > 240:
        return value[:240] + "…"
    return value


def _keyword_matches(text: str, keyword: str) -> bool:
    if len(keyword) <= 3 and keyword.isalpha():
        return bool(re.search(rf"\b{re.escape(keyword)}\b", text))
    return keyword in text


def deterministic_triage(symptom: str, specs: Sequence[ProcedureSpec]) -> AITriagePlan:
    """Roteador determinístico: garante 100% de funcionamento offline/sem chave."""
    read_only_ids = {spec.id for spec in specs if spec.read_only}
    modifying_ids = {spec.id for spec in specs if not spec.read_only}
    norm = (symptom or "").strip().lower()

    chosen = _DEFAULT_PLAYBOOK
    best_score = 0
    if norm:
        for pb in _PLAYBOOKS:
            score = sum(2 if _keyword_matches(norm, kw) else 0 for kw in pb["keywords"])
            if score > best_score:
                best_score = score
                chosen = pb

    procs = [pid for pid in chosen["procedures"] if pid in read_only_ids]
    if not procs and "system.overview" in read_only_ids:
        procs = ["system.overview"]
    rem = chosen["remediation"] if chosen["remediation"] in modifying_ids else None

    return AITriagePlan(
        symptom=symptom,
        intent_title=chosen["title"],
        procedures=procs,
        suggested_remediation=rem,
        rationale=chosen["rationale"],
        source="rule_fallback",
        provider="none",
        model="rule-based",
    )


def deterministic_explanation(
    symptom: str,
    executions: Sequence[Mapping[str, Any]],
    specs: Sequence[ProcedureSpec],
) -> AIExplanation:
    """Sintetiza diagnóstico e texto do chamado sem LLM, fiel aos CheckResults."""
    modifying_ids = {spec.id for spec in specs if not spec.read_only}
    steps: list[dict[str, Any]] = []
    is_demo = False
    for ex in executions:
        if ex.get("mode") == "demo":
            is_demo = True
        for st in ex.get("steps") or []:
            steps.append({**st, "procedure_id": ex.get("procedure_id"), "procedure_title": ex.get("procedure_title")})

    fails = [s for s in steps if s.get("status") == "fail"]
    warns = [s for s in steps if s.get("status") == "warn"]
    incs = [s for s in steps if s.get("status") == "inconclusive"]
    oks = [s for s in steps if s.get("status") == "pass"]

    if fails:
        headline = f"{len(fails)} problema(s) confirmado(s) na estação."
        root_cause = " ".join(f"{f.get('title')}: {f.get('message')}" for f in fails[:3])
    elif warns:
        headline = f"{len(warns)} alerta(s) identificado(s) sem falha crítica."
        root_cause = " ".join(f"{w.get('title')}: {w.get('message')}" for w in warns[:3])
    elif incs:
        headline = "Nenhum problema confirmado, mas parte da coleta ficou inconclusiva."
        root_cause = " ".join(f"{i.get('title')}: {i.get('message')}" for i in incs[:2])
    else:
        headline = "Todas as verificações executadas passaram sem desvios."
        root_cause = "Os indicadores verificados estão dentro do esperado no momento da coleta."

    next_steps: list[str] = []
    for item in fails + warns:
        rec = str(item.get("remediation") or "").strip()
        if rec and rec not in next_steps:
            next_steps.append(rec)
    if incs and len(next_steps) < 4:
        next_steps.append("Repetir a verificação como Administrador ou validar disponibilidade do módulo ausente.")
    if not next_steps:
        next_steps.append("Se o sintoma persistir, anexar o relatório abaixo e escalonar para N2.")

    # Sugere remediação apenas se houver desvio relacionado ou sintoma compatível.
    proc_ids_ran = {str(ex.get("procedure_id")) for ex in executions}
    suggested_rem: str | None = None
    if "printers.status" in proc_ids_ran and (fails or warns) and "maintenance.restart_spooler" in modifying_ids:
        suggested_rem = "maintenance.restart_spooler"
    elif "network.connectivity" in proc_ids_ran and (fails or warns) and "maintenance.flush_dns" in modifying_ids:
        suggested_rem = "maintenance.flush_dns"
    elif "performance.resources" in proc_ids_ran and (fails or warns) and "maintenance.clean_temp_files" in modifying_ids:
        suggested_rem = "maintenance.clean_temp_files"

    lines = [
        "# Resumo Técnico para o Chamado (DeskGuard)",
        f"Origem dos dados: {'SIMULAÇÃO (demonstração)' if is_demo else 'DADOS REAIS do endpoint'}",
    ]
    if symptom.strip():
        lines.append(f"Relato do usuário: {symptom.strip()}")
    lines.extend(["", f"Síntese: {headline}", f"Causa observada: {root_cause}", "", "## Evidências principais"])
    for item in (fails + warns)[:6]:
        tag = "[FALHA]" if item.get("status") == "fail" else "[ALERTA]"
        lines.append(f"- {tag} {item.get('title')}: {item.get('message')}")
    for item in incs[:4]:
        lines.append(f"- [NÃO VERIFICADO] {item.get('title')}: {item.get('message')}")
    if not (fails or warns):
        for item in oks[:5]:
            lines.append(f"- [OK] {item.get('title')}: {item.get('message')}")

    lines.extend(["", "## Próximos passos recomendados"])
    for step_txt in next_steps[:4]:
        lines.append(f"- {step_txt}")

    exec_refs = ", ".join(f"{ex.get('procedure_id')} ({str(ex.get('id', ''))[:8]})" for ex in executions)
    if exec_refs:
        lines.extend(["", f"Execuções auditadas: {exec_refs}"])

    return AIExplanation(
        headline=headline,
        root_cause=root_cause,
        next_steps=next_steps[:4],
        suggested_remediation=suggested_rem,
        ticket_text="\n".join(lines),
        source="rule_fallback",
        provider="none",
        model="rule-based",
    )


class AIAssistant:
    """Orquestrador com guardrails: valida toda saída do LLM contra o catálogo e as evidências."""

    def __init__(
        self,
        specs: Sequence[ProcedureSpec],
        *,
        config: AIConfig | None = None,
        generator: JSONGenerator | None = None,
    ) -> None:
        self.specs = list(specs)
        self.config = config or AIConfig()
        self.generator = generator if generator is not None else build_provider(self.config)

    def triage(self, symptom: str) -> AITriagePlan:
        """Escolhe apenas procedimentos READ_ONLY do catálogo para investigar a queixa."""
        clean_symptom = (symptom or "").strip()[:600]
        fallback = deterministic_triage(clean_symptom, self.specs)
        if not clean_symptom or self.generator is None:
            return fallback

        read_only_catalog = [
            {"id": s.id, "title": s.title, "summary": s.summary, "tags": list(s.tags)}
            for s in self.specs
            if s.read_only
        ]
        modifying_catalog = [
            {"id": s.id, "title": s.title, "summary": s.summary}
            for s in self.specs
            if not s.read_only
        ]
        read_only_ids = {item["id"] for item in read_only_catalog}
        modifying_ids = {item["id"] for item in modifying_catalog}

        system_prompt = (
            "Você é o agente de triagem N1/N2 do DeskGuard para Service Desk Windows. "
            "Responda APENAS com um objeto JSON válido com as chaves: "
            "intent_title (string curta em pt-BR), "
            "procedures (lista de 1 a 4 IDs escolhidos EXCLUSIVAMENTE de read_only_procedures), "
            "suggested_remediation (um ID de modifying_procedures ou null), "
            "rationale (1 frase em pt-BR explicando por que esses diagnósticos foram escolhidos). "
            "REGRA DE SEGURANÇA: nunca invente IDs fora da lista e nunca coloque procedimentos "
            "modificadores em 'procedures'."
        )
        user_prompt = json.dumps(
            {
                "relato_usuario": clean_symptom,
                "read_only_procedures": read_only_catalog,
                "modifying_procedures": modifying_catalog,
            },
            ensure_ascii=False,
        )

        try:
            raw = self.generator.generate_json(system_prompt, user_prompt)
        except LLMProviderError as exc:
            return AITriagePlan(
                symptom=fallback.symptom,
                intent_title=fallback.intent_title,
                procedures=fallback.procedures,
                suggested_remediation=fallback.suggested_remediation,
                rationale=fallback.rationale,
                source="rule_fallback",
                provider=self.generator.provider_name,
                model=self.generator.model_name,
                warnings=[f"Fallback determinístico acionado: {exc}"],
            )

        warnings: list[str] = []
        raw_procs = raw.get("procedures") if isinstance(raw.get("procedures"), list) else []
        valid_procs: list[str] = []
        for item in raw_procs:
            pid = str(item).strip()
            if pid in read_only_ids and pid not in valid_procs:
                valid_procs.append(pid)
            elif pid:
                warnings.append(f"Procedimento '{pid}' bloqueado pelo guardrail (fora da lista somente leitura).")

        if not valid_procs:
            warnings.append("Modelo não selecionou diagnósticos válidos; aplicado plano determinístico.")
            valid_procs = fallback.procedures

        raw_rem = raw.get("suggested_remediation")
        valid_rem: str | None = None
        if isinstance(raw_rem, str) and raw_rem.strip():
            candidate = raw_rem.strip()
            if candidate in modifying_ids:
                valid_rem = candidate
            else:
                warnings.append(f"Ação '{candidate}' descartada (fora do catálogo de manutenção).")

        intent, blocked_i = sanitize_text_guardrail(str(raw.get("intent_title") or fallback.intent_title)[:100])
        rationale, blocked_r = sanitize_text_guardrail(str(raw.get("rationale") or fallback.rationale)[:300])
        if blocked_i or blocked_r:
            warnings.append("Comando não autorizado removido do texto da triagem.")

        return AITriagePlan(
            symptom=clean_symptom,
            intent_title=intent or fallback.intent_title,
            procedures=valid_procs[:4],
            suggested_remediation=valid_rem,
            rationale=rationale or fallback.rationale,
            source="llm",
            provider=self.generator.provider_name,
            model=self.generator.model_name,
            warnings=warnings,
        )

    def explain(
        self,
        symptom: str,
        executions: Sequence[Mapping[str, Any]],
    ) -> AIExplanation:
        """Explica o resultado citando apenas os dados reais/simulados das execuções."""
        clean_symptom = (symptom or "").strip()[:600]
        fallback = deterministic_explanation(clean_symptom, executions, self.specs)
        if not executions or self.generator is None:
            return fallback

        modifying_catalog = [
            {"id": s.id, "title": s.title, "summary": s.summary}
            for s in self.specs
            if not s.read_only
        ]
        modifying_ids = {item["id"] for item in modifying_catalog}

        compact_execs = []
        has_inconclusive = False
        has_confirmed = False
        for ex in executions:
            compact_steps = []
            for st in ex.get("steps") or []:
                status = st.get("status")
                if status == "inconclusive":
                    has_inconclusive = True
                if status in ("fail", "warn"):
                    has_confirmed = True
                compact_steps.append(
                    {
                        "check_id": st.get("check_id"),
                        "title": st.get("title"),
                        "status": status,
                        "severity": st.get("severity"),
                        "message": st.get("message"),
                        "remediation": st.get("remediation"),
                        "evidence": redact_evidence(st.get("evidence") or {}),
                    }
                )
            compact_execs.append(
                {
                    "procedure_id": ex.get("procedure_id"),
                    "procedure_title": ex.get("procedure_title"),
                    "mode": ex.get("mode"),
                    "outcome": ex.get("outcome"),
                    "steps": compact_steps,
                }
            )

        system_prompt = (
            "Você é um analista sênior de Service Desk Windows redigindo a análise do DeskGuard. "
            "Responda APENAS com um objeto JSON válido contendo: "
            "headline (1 frase clara em pt-BR), "
            "root_cause (explicação objetiva em pt-BR citando APENAS fatos presentes em 'execucoes'), "
            "next_steps (lista de 1 a 4 ações práticas em pt-BR sem comandos destrutivos de shell), "
            "suggested_remediation (ID de 'modifying_procedures' aplicável ou null), "
            "ticket_text (texto pronto para colar no chamado em pt-BR com relato, achados e próximos passos). "
            "REGRAS OBRIGATÓRIAS: "
            "1) Etapa 'inconclusive' significa 'não foi possível verificar', NUNCA diga que falhou ou que passou. "
            "2) Se não houver 'fail' nem 'warn', diga claramente que nenhum problema foi confirmado nas coletas. "
            "3) Nunca invente números, serviços, IPs ou comandos shell perigosos."
        )
        user_prompt = json.dumps(
            {
                "relato_usuario": clean_symptom,
                "execucoes": compact_execs,
                "modifying_procedures": modifying_catalog,
            },
            ensure_ascii=False,
        )

        try:
            raw = self.generator.generate_json(system_prompt, user_prompt)
        except LLMProviderError as exc:
            return AIExplanation(
                headline=fallback.headline,
                root_cause=fallback.root_cause,
                next_steps=fallback.next_steps,
                suggested_remediation=fallback.suggested_remediation,
                ticket_text=fallback.ticket_text,
                source="rule_fallback",
                provider=self.generator.provider_name,
                model=self.generator.model_name,
                guardrail_notes=[f"Fallback determinístico acionado: {exc}"],
            )

        notes: list[str] = []
        headline, b1 = sanitize_text_guardrail(str(raw.get("headline") or fallback.headline)[:180])
        root_cause, b2 = sanitize_text_guardrail(str(raw.get("root_cause") or fallback.root_cause)[:700])
        ticket_text, b3 = sanitize_text_guardrail(str(raw.get("ticket_text") or fallback.ticket_text)[:3000])

        raw_steps = raw.get("next_steps") if isinstance(raw.get("next_steps"), list) else []
        next_steps: list[str] = []
        b4 = False
        for item in raw_steps[:4]:
            cleaned, blocked = sanitize_text_guardrail(str(item)[:240])
            b4 = b4 or blocked
            if cleaned:
                next_steps.append(cleaned)
        if not next_steps:
            next_steps = fallback.next_steps

        if b1 or b2 or b3 or b4:
            notes.append("Comandos potencialmente destrutivos foram bloqueados pelo guardrail.")

        # Guardrail de fidelidade: se não houve nenhum fail/warn mas o modelo não mencionou que
        # há itens inconclusivos, anexa nota explícita.
        if has_inconclusive and not has_confirmed and "inconclusiv" not in (headline + " " + root_cause).lower() and "não foi possível" not in (headline + " " + root_cause).lower():
            root_cause = f"{root_cause} (Nota: há etapas não verificadas/inconclusivas nesta coleta.)".strip()
            notes.append("Nota de transparência adicionada para etapas inconclusivas.")

        raw_rem = raw.get("suggested_remediation")
        valid_rem: str | None = None
        if isinstance(raw_rem, str) and raw_rem.strip():
            candidate = raw_rem.strip()
            if candidate in modifying_ids:
                valid_rem = candidate
            else:
                notes.append(f"Remediação '{candidate}' descartada (fora do catálogo).")

        return AIExplanation(
            headline=headline or fallback.headline,
            root_cause=root_cause or fallback.root_cause,
            next_steps=next_steps,
            suggested_remediation=valid_rem,
            ticket_text=ticket_text or fallback.ticket_text,
            source="llm",
            provider=self.generator.provider_name,
            model=self.generator.model_name,
            guardrail_notes=notes,
        )

