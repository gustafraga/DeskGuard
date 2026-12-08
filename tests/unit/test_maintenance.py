"""Testes dos procedimentos de manutenção (ações modificadoras)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from deskguard import cli
from deskguard.catalog import registry
from deskguard.collectors.base import ProbeContext
from deskguard.collectors.powershell import PowerShellOutcome, PowerShellRunner, script_path
from deskguard.domain.enums import Capability, CheckStatus, ExecutionMode, PrivilegeLevel
from deskguard.procedures import maintenance


def _ctx(mode: ExecutionMode = ExecutionMode.LIVE) -> ProbeContext:
    return ProbeContext(execution_id="exec-test", mode=mode, timeout_s=5.0)


@pytest.mark.parametrize(
    "procedure_id",
    [
        "maintenance.flush_dns",
        "maintenance.clean_temp_files",
        "maintenance.restart_spooler",
        "maintenance.optimize_memory",
        "maintenance.empty_recycle_bin",
        "maintenance.clear_print_queue",
        "maintenance.gpupdate",
        "maintenance.purge_kerberos",
        "maintenance.resync_time",
    ],
)
def test_procedimentos_de_manutencao_sao_modificadores_e_rodam_em_demo(
    procedure_id: str,
) -> None:
    registry.load_builtin_procedures()
    spec = registry.get_spec(procedure_id)
    assert spec.capability is Capability.MODIFYING
    assert spec.requires_approval is True

    proc = registry.get_factory(procedure_id)().for_mode(ExecutionMode.DEMO)
    checks = proc.run(_ctx(ExecutionMode.DEMO))
    assert len(checks) == 1
    assert checks[0].status is CheckStatus.PASS
    assert checks[0].simulated is True


def test_system_repair_foi_removido_do_catalogo() -> None:
    registry.load_builtin_procedures()
    assert not registry.is_registered("maintenance.system_repair")


def test_flush_dns_executa_ipconfig_sem_powershell_run_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chamadas: list[list[str]] = []

    def _fake_run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        chamadas.append(cmd)
        return subprocess.CompletedProcess(
            cmd, 0, stdout=b"Libera\xc3\xa7\xc3\xa3o do Cache do DNS Resolver bem-sucedida.", stderr=b""
        )

    monkeypatch.setattr(maintenance.subprocess, "run", _fake_run)
    proc = maintenance.FlushDnsProcedure().for_mode(ExecutionMode.LIVE)
    checks = proc.run(_ctx())

    assert chamadas == [["ipconfig", "/flushdns"]]
    assert checks[0].status is CheckStatus.PASS


def test_flush_dns_falha_quando_ipconfig_retorna_erro(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        maintenance.subprocess,
        "run",
        lambda cmd, **_: subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"falha"),
    )
    checks = maintenance.FlushDnsProcedure().for_mode(ExecutionMode.LIVE).run(_ctx())
    assert checks[0].status is CheckStatus.FAIL


def test_clean_temp_interpreta_payload_do_script(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_script(self: PowerShellRunner, script: Path, *_: object, **__: object) -> PowerShellOutcome:
        assert script.name == "clean_temp.ps1"
        assert script.exists()
        return PowerShellOutcome(
            ok=True,
            payload={"maintenance.temp": {"cleaned_files": 12, "cleaned_mb": 3.5, "older_than_days": 7}},
            stdout="",
            stderr="",
            duration_ms=20,
            returncode=0,
        )

    monkeypatch.setattr(PowerShellRunner, "run_script", _fake_script)
    checks = maintenance.CleanTempFilesProcedure().for_mode(ExecutionMode.LIVE).run(_ctx())
    assert checks[0].status is CheckStatus.PASS
    assert "12" in checks[0].message
    assert "7 dias" in checks[0].message


def test_restart_spooler_sem_admin_fica_inconclusivo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = maintenance.RestartSpoolerProcedure.spec
    assert spec.privilege is PrivilegeLevel.ELEVATED
    monkeypatch.setattr(maintenance, "is_admin", lambda: False)

    checks = maintenance.RestartSpoolerProcedure().for_mode(ExecutionMode.LIVE).run(_ctx())
    assert checks[0].status is CheckStatus.INCONCLUSIVE
    assert checks[0].error_code == "ADMIN_REQUIRED"


def test_restart_spooler_com_admin_valida_estado_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(maintenance, "is_admin", lambda: True)

    def _fake_script(self: PowerShellRunner, script: Path, *_: object, **__: object) -> PowerShellOutcome:
        assert script.name == "restart_spooler.ps1"
        assert script.exists()
        return PowerShellOutcome(
            ok=True,
            payload={"spooler": {"service": "Spooler", "before_status": "Stopped", "after_status": "Running"}},
            stdout="",
            stderr="",
            duration_ms=50,
            returncode=0,
        )

    monkeypatch.setattr(PowerShellRunner, "run_script", _fake_script)
    checks = maintenance.RestartSpoolerProcedure().for_mode(ExecutionMode.LIVE).run(_ctx())
    assert checks[0].status is CheckStatus.PASS
    assert checks[0].evidence["after_status"] == "Running"


def test_scripts_powershell_sao_compativeis_com_ps51() -> None:
    """Garante que nenhum script usa parametros exclusivos do PowerShell 7+."""
    scripts_dir = script_path("system_overview.ps1").parent
    scripts = list(scripts_dir.rglob("*.ps1"))
    assert scripts
    for script in scripts:
        conteudo = script.read_text(encoding="utf-8-sig")
        assert "-AsHashtable" not in conteudo, f"{script.name} usa -AsHashtable (incompatível com PS 5.1)"


def test_cli_recusa_procedimento_modificador_sem_approve_e_limpa_banco(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("DESKGUARD_HOME", str(tmp_path))

    assert cli.main(["run", "maintenance.flush_dns", "--mode", "demo"]) == 2
    assert "confirmação" in capsys.readouterr().err.lower()

    assert cli.main(["run", "maintenance.flush_dns", "--mode", "demo", "--approve"]) == 0
    capsys.readouterr()

    assert cli.main(["db", "clean"]) == 0
    assert "1 execução" in capsys.readouterr().out

