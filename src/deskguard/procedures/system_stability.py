"""Procedimento ``system.stability`` — reinício pendente, inicialização e falhas de apps."""

from __future__ import annotations

from typing import Any

from deskguard.catalog.registry import register
from deskguard.collectors.base import Collector, ProbeContext
from deskguard.collectors.powershell import PowerShellRunner, script_path
from deskguard.domain.enums import Capability, PrivilegeLevel, Severity
from deskguard.domain.results import CheckResult
from deskguard.domain.spec import ProcedureSpec, StepSpec
from deskguard.errors import CollectorError
from deskguard.procedures.base import Procedure

_SCRIPT_NAME = "system_stability.ps1"
_DEMO_MARK = "DADOS SIMULADOS — modo demonstração, não refletem o estado real."


def interpret_system_stability(
    payload: dict[str, Any], duration_ms: int | None = None
) -> list[CheckResult]:
    results: list[CheckResult] = []

    # 1. Reinicialização pendente
    pr = payload.get("pending_reboot")
    if isinstance(pr, dict) and "error" not in pr:
        reasons = pr.get("reasons") or []
        if pr.get("reboot_pending"):
            results.append(
                CheckResult.warning(
                    "stability.pending_reboot",
                    "Reinicialização pendente do Windows",
                    f"Há reinicialização pendente ({', '.join(str(r) for r in reasons)}). Instalações, atualizações e drivers podem falhar até reiniciar.",
                    severity=Severity.MEDIUM,
                    remediation="Salve os trabalhos abertos e execute um 'Reiniciar' completo no Windows.",
                    evidence=pr,
                    duration_ms=duration_ms,
                )
            )
        else:
            results.append(
                CheckResult.ok(
                    "stability.pending_reboot",
                    "Reinicialização pendente do Windows",
                    "Nenhuma reinicialização pendente registrada pelo Windows Update/CBS.",
                    evidence=pr,
                    duration_ms=duration_ms,
                )
            )
    else:
        results.append(
            CheckResult.inconclusive(
                "stability.pending_reboot",
                "Reinicialização pendente do Windows",
                "Não foi possível verificar as chaves de reinicialização pendente.",
                error_code="REBOOT_CHECK_FAILED",
                duration_ms=duration_ms,
            )
        )

    # 2. Programas na inicialização (Startup)
    startup = payload.get("startup_apps")
    if isinstance(startup, list):
        count = len(startup)
        if count >= 12:
            results.append(
                CheckResult.warning(
                    "stability.startup_apps",
                    "Programas na inicialização (boot)",
                    f"{count} programas configurados para abrir junto com o Windows — pode deixar o login lento.",
                    severity=Severity.LOW,
                    remediation="Revise no Gerenciador de Tarefas > Inicializar os itens não corporativos que podem ser desativados.",
                    evidence={"startup_apps": startup},
                    duration_ms=duration_ms,
                )
            )
        else:
            results.append(
                CheckResult.ok(
                    "stability.startup_apps",
                    "Programas na inicialização (boot)",
                    f"{count} programa(s) registrado(s) na inicialização automática.",
                    evidence={"startup_apps": startup},
                    duration_ms=duration_ms,
                )
            )
    else:
        results.append(
            CheckResult.inconclusive(
                "stability.startup_apps",
                "Programas na inicialização (boot)",
                "Não foi possível listar os itens de inicialização.",
                error_code="STARTUP_QUERY_FAILED",
                duration_ms=duration_ms,
            )
        )

    # 3. Falhas e travamentos recentes (Event Viewer - 3 dias)
    crashes = payload.get("recent_crashes")
    if isinstance(crashes, list):
        bsods = [c for c in crashes if isinstance(c, dict) and c.get("event_id") in (41, 1001)]
        if bsods:
            results.append(
                CheckResult.fail(
                    "stability.recent_crashes",
                    "Travamentos e erros críticos recentes (72h)",
                    f"{len(bsods)} desligamento(s) inesperado(s)/BugCheck e {len(crashes) - len(bsods)} erro(s) de aplicativo nos últimos 3 dias.",
                    severity=Severity.HIGH,
                    remediation="Investigue fonte de energia, drivers recentes ou superaquecimento; anexe os eventos ao chamado N2.",
                    evidence={"recent_crashes": crashes},
                    duration_ms=duration_ms,
                )
            )
        elif len(crashes) >= 3:
            results.append(
                CheckResult.warning(
                    "stability.recent_crashes",
                    "Travamentos e erros críticos recentes (72h)",
                    f"{len(crashes)} falha(s)/travamento(s) de aplicativos registrados nos últimos 3 dias (ex.: {crashes[0].get('summary')}).",
                    severity=Severity.MEDIUM,
                    remediation="Verifique se o aplicativo afetado precisa de reparo de instalação, limpeza de cache ou atualização.",
                    evidence={"recent_crashes": crashes},
                    duration_ms=duration_ms,
                )
            )
        else:
            results.append(
                CheckResult.ok(
                    "stability.recent_crashes",
                    "Travamentos e erros críticos recentes (72h)",
                    f"Sem recorrência crítica de crashes nos últimos 3 dias ({len(crashes)} ocorrência(s)).",
                    evidence={"recent_crashes": crashes},
                    duration_ms=duration_ms,
                )
            )
    else:
        results.append(
            CheckResult.inconclusive(
                "stability.recent_crashes",
                "Travamentos e erros críticos recentes (72h)",
                "Não foi possível consultar o Visualizador de Eventos.",
                error_code="EVENTLOG_UNAVAILABLE",
                duration_ms=duration_ms,
            )
        )

    return results


@register
class SystemStabilityProcedure(Procedure):
    """Verifica reinício pendente, carga de programas no boot e erros recentes no Event Viewer."""

    spec = ProcedureSpec(
        id="system.stability",
        title="Estabilidade, inicialização e falhas de aplicativos",
        category="Sistema",
        summary="Checa se há reinício pendente do Windows Update, excesso de programas abrindo no boot e crashes recentes no Event Viewer.",
        description=(
            "Investiga aplicativos fechando sozinhos (Outlook, Teams, ERP), tela azul/desligamento "
            "inesperado nas últimas 72h, lentidão de login por excesso de programas na inicialização "
            "e bloqueios causados por reinicialização pendente do Windows."
        ),
        capability=Capability.READ_ONLY,
        privilege=PrivilegeLevel.USER,
        risk_notes=("Somente leitura sobre chaves públicas de boot, WMI e log de eventos de Aplicação/Sistema.",),
        prerequisites=("Windows com acesso de leitura ao Event Log de Aplicação.",),
        expected_outcomes=(
            "Desligamento inesperado/BSOD recente: falha confirmada.",
            "Reinício pendente, >= 12 apps no boot ou >= 3 crashes de aplicativo: alerta.",
        ),
        steps=(
            StepSpec("stability.pending_reboot", "Reinicialização pendente do Windows", "Verifica chaves CBS, Windows Update e troca de arquivos pendente."),
            StepSpec("stability.startup_apps", "Programas na inicialização (boot)", "Lista aplicativos configurados para iniciar junto com a sessão."),
            StepSpec("stability.recent_crashes", "Travamentos e erros críticos recentes (72h)", "Consulta Application Error, Application Hang e Kernel-Power nos últimos 3 dias."),
        ),
        version="1.0.0",
        tags=("crash", "fechando", "travando", "erro", "eventos", "boot", "inicialização", "update", "reiniciar"),
    )

    def build_collectors(self) -> list[Collector]:
        return [Collector(check_id="stability.snapshot", title="Coleta de estabilidade", fn=self._collect)]

    def build_demo_collectors(self) -> list[Collector]:
        def _demo(_ctx: ProbeContext) -> list[CheckResult]:
            sample = {
                "pending_reboot": {"reboot_pending": True, "reasons": ["Windows Update"]},
                "startup_apps": [
                    {"name": "Microsoft Teams", "location": "HKCU\\Run", "command": "ms-teams.exe"},
                    {"name": "OneDrive", "location": "HKCU\\Run", "command": "OneDrive.exe /background"},
                ],
                "recent_crashes": [
                    {"time": "2026-12-07 15:20", "source": "Application Hang", "event_id": 1002, "summary": "O programa OUTLOOK.EXE parou de interagir com o Windows."},
                    {"time": "2026-12-07 16:05", "source": "Application Error", "event_id": 1000, "summary": "Nome do aplicativo com falha: OUTLOOK.EXE."},
                    {"time": "2026-12-08 09:10", "source": "Application Hang", "event_id": 1002, "summary": "O programa OUTLOOK.EXE parou de interagir com o Windows."},
                ],
            }
            return [
                CheckResult(
                    check_id=item.check_id,
                    title=item.title,
                    status=item.status,
                    message=item.message,
                    severity=item.severity,
                    evidence={**item.evidence, "simulated": True, "notice": _DEMO_MARK},
                    remediation=item.remediation,
                    simulated=True,
                )
                for item in interpret_system_stability(sample, duration_ms=16)
            ]

        return [Collector(check_id="stability.demo", title="Estabilidade (simulado)", fn=_demo)]

    def _collect(self, ctx: ProbeContext) -> list[CheckResult]:
        runner = PowerShellRunner()
        try:
            outcome = runner.run_script(script_path(_SCRIPT_NAME), {}, timeout_s=ctx.timeout_s)
        except CollectorError as exc:
            return [
                CheckResult.inconclusive(
                    step.id,
                    step.title,
                    "Não foi possível executar a coleta de estabilidade.",
                    error_code="POWERSHELL_ERROR",
                    evidence={"detail": str(exc)[:300]},
                )
                for step in self.spec.steps
            ]
        if not outcome.ok:
            return [
                CheckResult.inconclusive(
                    step.id,
                    step.title,
                    "A coleta de estabilidade retornou incompleta.",
                    error_code="POWERSHELL_FAILED",
                    duration_ms=outcome.duration_ms,
                )
                for step in self.spec.steps
            ]
        return interpret_system_stability(outcome.payload, duration_ms=outcome.duration_ms)

