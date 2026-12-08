"""Testes dos diagnósticos corporativos (corporate.workspace e system.stability) e do pulso ao vivo."""

from __future__ import annotations

from fastapi.testclient import TestClient

from deskguard.catalog import registry
from deskguard.collectors.base import ProbeContext
from deskguard.domain.enums import Capability, CheckStatus, ExecutionMode
from deskguard.procedures.corporate_workspace import interpret_corporate_workspace
from deskguard.procedures.system_stability import interpret_system_stability
from deskguard.services.presentation import build_technical_tables


def test_corporate_workspace_detecta_smb_desconectado_prt_ausente_proxy_e_certificado() -> None:
    payload = {
        "smb_mappings": [{"local_path": "Z:", "remote_path": "\\\\srv\\dados", "status": "Disconnected"}],
        "sso_join": {"azureadjoined": "YES", "domainjoined": "YES", "azureadprt": "NO"},
        "proxy_vpn": {"proxy_enabled": True, "proxy_server": "10.0.0.1:8080", "pac_url": "", "active_vpn_adapters": []},
        "time_sync": {"w32time_status": "Stopped", "w32time_start_type": "Disabled", "timezone": "UTC"},
        "certificates": [{"subject": "e-CPF Joao", "issuer": "ICP-Brasil", "expires_at": "2025-01-01", "days_left": -10}],
    }
    by_id = {c.check_id: c for c in interpret_corporate_workspace(payload)}
    assert by_id["corp.smb_shares"].status is CheckStatus.FAIL
    assert by_id["corp.sso_join"].status is CheckStatus.WARN
    assert by_id["corp.proxy_vpn"].status is CheckStatus.WARN
    assert by_id["corp.time_sync"].status is CheckStatus.WARN
    assert by_id["corp.certificates"].status is CheckStatus.WARN

    tables = build_technical_tables(by_id["corp.smb_shares"].evidence)
    assert tables and tables[0].title == "Unidades de rede mapeadas (SMB)"


def test_system_stability_detecta_reboot_pendente_startup_pesado_e_bsod() -> None:
    payload = {
        "pending_reboot": {"reboot_pending": True, "reasons": ["Windows Update"]},
        "startup_apps": [{"name": f"App{i}", "location": "HKCU\\Run", "command": "app.exe"} for i in range(13)],
        "recent_crashes": [
            {"time": "2026-12-08 08:00", "source": "Microsoft-Windows-Kernel-Power", "event_id": 41, "summary": "Desligamento inesperado"}
        ],
    }
    by_id = {c.check_id: c for c in interpret_system_stability(payload)}
    assert by_id["stability.pending_reboot"].status is CheckStatus.WARN
    assert by_id["stability.startup_apps"].status is CheckStatus.WARN
    assert by_id["stability.recent_crashes"].status is CheckStatus.FAIL


def test_novos_diagnosticos_corporativos_sao_readonly_e_rodam_em_demo() -> None:
    registry.load_builtin_procedures()
    for pid in ("corporate.workspace", "system.stability"):
        spec = registry.get_spec(pid)
        assert spec.capability is Capability.READ_ONLY
        checks = (
            registry.get_factory(pid)()
            .for_mode(ExecutionMode.DEMO)
            .run(ProbeContext(execution_id="demo", mode=ExecutionMode.DEMO, timeout_s=5.0))
        )
        assert checks
        assert all(c.simulated is True for c in checks)


def test_endpoint_pulse_responde_instantaneo(client: TestClient) -> None:
    resp = client.get("/api/pulse")
    assert resp.status_code == 200
    body = resp.json()
    assert "memory" in body
    assert "disk" in body
    assert "temp_estimate" in body
    assert body["hostname"]

