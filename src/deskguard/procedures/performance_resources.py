"""Procedimento ``performance.resources`` — diagnóstico de lentidão e uso de recursos."""

from __future__ import annotations

from typing import Any

from deskguard.catalog.registry import register
from deskguard.collectors.base import Collector, ProbeContext
from deskguard.collectors.powershell import PowerShellRunner, script_path
from deskguard.collectors.python_stdlib import collect_storage
from deskguard.domain.enums import Capability, PrivilegeLevel, Severity
from deskguard.domain.results import CheckResult
from deskguard.domain.spec import ProcedureSpec, StepSpec
from deskguard.errors import CollectorError
from deskguard.procedures.base import Procedure

_SCRIPT_NAME = "performance_resources.ps1"
_DEMO_MARK = "DADOS SIMULADOS — modo demonstração, não refletem o estado real."


def interpret_performance(payload: dict[str, Any], duration_ms: int | None = None) -> list[CheckResult]:
    """Interpreta os dados coletados de CPU/RAM, processos e tempo sem reiniciar."""
    results: list[CheckResult] = []
    summary = payload.get("summary")

    if not isinstance(summary, dict) or "error" in summary:
        detail = summary.get("error") if isinstance(summary, dict) else "ausente"
        return [
            CheckResult.inconclusive(
                "perf.memory_cpu",
                "Memória e processador",
                "Não foi possível consultar o uso de memória e CPU via WMI.",
                error_code="WMI_UNAVAILABLE",
                evidence={"detail": str(detail)[:300]},
                duration_ms=duration_ms,
            ),
            CheckResult.inconclusive(
                "perf.uptime",
                "Tempo sem reiniciar",
                "Não foi possível determinar o tempo de atividade do Windows.",
                error_code="WMI_UNAVAILABLE",
                duration_ms=duration_ms,
            ),
        ]

    mem_pct = float(summary.get("memory_used_percent") or 0.0)
    mem_used = summary.get("memory_used_gb")
    mem_total = summary.get("memory_total_gb")
    cpu_pct = summary.get("cpu_load_percent")
    cpu_txt = f" · CPU em {cpu_pct}%" if cpu_pct is not None else ""

    if mem_pct >= 90.0:
        results.append(
            CheckResult.fail(
                "perf.memory_cpu",
                "Memória e processador",
                f"Memória física saturada: {mem_pct}% em uso ({mem_used} GB de {mem_total} GB){cpu_txt}.",
                severity=Severity.HIGH,
                remediation="Feche os aplicativos no topo da lista de consumo ou reinicie a estação.",
                evidence=summary,
                duration_ms=duration_ms,
            )
        )
    elif mem_pct >= 80.0 or (cpu_pct is not None and float(cpu_pct) >= 85.0):
        results.append(
            CheckResult.warning(
                "perf.memory_cpu",
                "Memória e processador",
                f"Pressão elevada de recursos: RAM em {mem_pct}% ({mem_used}/{mem_total} GB){cpu_txt}.",
                severity=Severity.MEDIUM,
                remediation="Verifique os processos de maior consumo abaixo antes de abrir chamado de hardware.",
                evidence=summary,
                duration_ms=duration_ms,
            )
        )
    else:
        results.append(
            CheckResult.ok(
                "perf.memory_cpu",
                "Memória e processador",
                f"Uso normal de recursos: RAM em {mem_pct}% ({mem_used}/{mem_total} GB){cpu_txt}.",
                evidence=summary,
                duration_ms=duration_ms,
            )
        )

    uptime_h = float(summary.get("uptime_hours") or 0.0)
    uptime_days = round(uptime_h / 24.0, 1)
    uptime_ev = {"uptime_hours": uptime_h, "uptime_days": uptime_days, "last_boot": summary.get("last_boot")}
    if uptime_h >= 168.0:
        results.append(
            CheckResult.warning(
                "perf.uptime",
                "Tempo sem reiniciar",
                f"Computador ligado há {uptime_days} dias ({uptime_h} h) sem reinicialização completa.",
                severity=Severity.LOW,
                remediation="Solicite um 'Reiniciar' (não 'Desligar', por causa da Inicialização Rápida do Windows).",
                evidence=uptime_ev,
                duration_ms=duration_ms,
            )
        )
    else:
        results.append(
            CheckResult.ok(
                "perf.uptime",
                "Tempo sem reiniciar",
                f"Tempo de atividade dentro do esperado ({uptime_h} h).",
                evidence=uptime_ev,
                duration_ms=duration_ms,
            )
        )

    processes = payload.get("top_processes")
    if isinstance(processes, list) and processes:
        top = processes[0]
        results.append(
            CheckResult.ok(
                "perf.processes",
                "Processos que mais consomem memória",
                f"Maior consumo atual: {top.get('name')} ({top.get('memory_mb')} MB).",
                evidence={"processes": processes},
                duration_ms=duration_ms,
            )
        )
    else:
        results.append(
            CheckResult.inconclusive(
                "perf.processes",
                "Processos que mais consomem memória",
                "Não foi possível listar os processos em execução.",
                error_code="PROCESS_LIST_EMPTY",
                duration_ms=duration_ms,
            )
        )

    return results


@register
class PerformanceResourcesProcedure(Procedure):
    """Diagnóstico somente leitura de lentidão: memória, CPU, processos, uptime e disco."""

    spec = ProcedureSpec(
        id="performance.resources",
        title="Desempenho e uso de recursos",
        category="Sistema",
        summary="Verifica uso de memória RAM, carga de CPU, processos mais pesados, tempo sem reiniciar e espaço em disco.",
        description=(
            "Investiga queixas de computador lento ou travando. Mede a saturação de "
            "memória RAM e CPU, lista os 8 processos que mais consomem memória, "
            "identifica máquinas sem reiniciar há mais de 7 dias e checa discos cheios."
        ),
        capability=Capability.READ_ONLY,
        privilege=PrivilegeLevel.USER,
        risk_notes=(
            "Somente leitura: nenhum processo é encerrado e nenhuma configuração é alterada.",
            "Lista apenas nome, PID, memória e tempo de CPU dos 8 maiores processos (sem linha de comando).",
        ),
        prerequisites=("Windows com PowerShell 5.1 e serviço WMI ativo.",),
        expected_outcomes=(
            "RAM >= 90% ou disco >= 90%: falha confirmada.",
            "RAM >= 80%, CPU >= 85% ou mais de 7 dias sem reiniciar: alerta com recomendação.",
        ),
        steps=(
            StepSpec(
                id="perf.memory_cpu",
                title="Memória e processador",
                description="Percentual de memória física em uso e carga atual do processador.",
            ),
            StepSpec(
                id="perf.uptime",
                title="Tempo sem reiniciar",
                description="Horas desde o último boot completo (alerta acima de 7 dias).",
            ),
            StepSpec(
                id="perf.processes",
                title="Processos que mais consomem memória",
                description="Top 8 processos por uso de memória física (Working Set).",
            ),
            StepSpec(
                id="system.storage",
                title="Armazenamento",
                description="Espaço livre nos volumes fixos.",
            ),
        ),
        version="1.0.0",
        tags=("lento", "lentidão", "memória", "ram", "cpu", "processos", "disco"),
    )

    def build_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="perf.snapshot",
                title="Recursos e processos",
                description="Coleta uso de CPU, RAM, uptime e processos via PowerShell.",
                fn=self._collect_snapshot,
            ),
            Collector(
                check_id="system.storage",
                title="Armazenamento",
                description="Espaço livre nos volumes fixos.",
                fn=collect_storage,
            ),
        ]

    def build_demo_collectors(self) -> list[Collector]:
        def _demo(_ctx: ProbeContext) -> list[CheckResult]:
            sample = {
                "summary": {
                    "simulated": True,
                    "notice": _DEMO_MARK,
                    "cpu_load_percent": 34.0,
                    "memory_total_gb": 16.0,
                    "memory_used_gb": 13.6,
                    "memory_free_gb": 2.4,
                    "memory_used_percent": 85.0,
                    "uptime_hours": 214.5,
                    "last_boot": "2026-11-29T11:00:00Z",
                },
                "top_processes": [
                    {"name": "msedge", "pid": 8420, "memory_mb": 1480.5, "cpu_seconds": 412.3},
                    {"name": "Teams", "pid": 6120, "memory_mb": 920.0, "cpu_seconds": 198.1},
                    {"name": "EXCEL", "pid": 1104, "memory_mb": 540.2, "cpu_seconds": 85.4},
                ],
            }
            checks = [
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
                for item in interpret_performance(sample, duration_ms=15)
            ]
            checks.append(
                CheckResult.ok(
                    "system.storage",
                    "Armazenamento",
                    "Volumes fixos com espaço livre adequado (simulado).",
                    evidence={
                        "simulated": True,
                        "notice": _DEMO_MARK,
                        "volumes": [{"path": "C:\\", "total_gb": 238.0, "free_gb": 64.2, "used_percent": 73.0}],
                    },
                    simulated=True,
                )
            )
            return checks

        return [
            Collector(
                check_id="perf.demo",
                title="Recursos e processos (simulado)",
                fn=_demo,
            )
        ]

    def _collect_snapshot(self, ctx: ProbeContext) -> list[CheckResult]:
        runner = PowerShellRunner()
        try:
            outcome = runner.run_script(
                script_path(_SCRIPT_NAME), {}, timeout_s=ctx.timeout_s
            )
        except CollectorError as exc:
            return interpret_performance({"summary": {"error": str(exc)}})

        if not outcome.ok:
            return interpret_performance(
                {"summary": {"error": outcome.stderr.strip() or "Falha no script"}},
                duration_ms=outcome.duration_ms,
            )
        return interpret_performance(outcome.payload, duration_ms=outcome.duration_ms)

