"""Testes do procedimento ``performance.resources`` (PC lento)."""

from __future__ import annotations

from deskguard.catalog import registry
from deskguard.collectors.base import ProbeContext
from deskguard.domain.enums import Capability, CheckStatus, ExecutionMode
from deskguard.procedures.performance_resources import interpret_performance
from deskguard.services.presentation import build_technical_tables


def test_performance_resources_registrado_e_somente_leitura() -> None:
    registry.load_builtin_procedures()
    spec = registry.get_spec("performance.resources")
    assert spec.capability is Capability.READ_ONLY
    assert spec.read_only is True
    assert len(spec.steps) == 4


def test_interpret_performance_detecta_memoria_saturada_e_uptime_alto() -> None:
    payload = {
        "summary": {
            "cpu_load_percent": 40.0,
            "memory_total_gb": 8.0,
            "memory_used_gb": 7.5,
            "memory_free_gb": 0.5,
            "memory_used_percent": 93.8,
            "uptime_hours": 240.0,
            "last_boot": "2026-11-28T10:00:00Z",
        },
        "top_processes": [
            {"name": "chrome", "pid": 1234, "memory_mb": 2100.0, "cpu_seconds": 300.0},
        ],
    }
    results = {item.check_id: item for item in interpret_performance(payload)}
    assert results["perf.memory_cpu"].status is CheckStatus.FAIL
    assert results["perf.uptime"].status is CheckStatus.WARN
    assert results["perf.processes"].status is CheckStatus.PASS
    assert "chrome" in results["perf.processes"].message

    tables = build_technical_tables(results["perf.processes"].evidence)
    assert tables and tables[0].title == "Processos por consumo de memória"


def test_interpret_performance_saudavel_e_erro_wmi_inconclusivo() -> None:
    ok_results = {
        item.check_id: item
        for item in interpret_performance(
            {
                "summary": {
                    "cpu_load_percent": 12.0,
                    "memory_total_gb": 16.0,
                    "memory_used_gb": 6.4,
                    "memory_used_percent": 40.0,
                    "uptime_hours": 8.0,
                },
                "top_processes": [{"name": "explorer", "pid": 100, "memory_mb": 120.0, "cpu_seconds": 5.0}],
            }
        )
    }
    assert ok_results["perf.memory_cpu"].status is CheckStatus.PASS
    assert ok_results["perf.uptime"].status is CheckStatus.PASS

    inc_results = interpret_performance({"summary": {"error": "acesso negado"}})
    assert all(item.status is CheckStatus.INCONCLUSIVE for item in inc_results)


def test_performance_resources_roda_em_modo_demo() -> None:
    registry.load_builtin_procedures()
    proc = registry.get_factory("performance.resources")().for_mode(ExecutionMode.DEMO)
    checks = proc.run(ProbeContext(execution_id="demo-perf", mode=ExecutionMode.DEMO, timeout_s=5.0))
    assert len(checks) == 4
    assert all(item.simulated is True for item in checks)

