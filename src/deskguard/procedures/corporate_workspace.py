"""Procedimento ``corporate.workspace`` — ambiente corporativo (SMB, SSO, Proxy/VPN, NTP e Certificados)."""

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

_SCRIPT_NAME = "corporate_workspace.ps1"
_DEMO_MARK = "DADOS SIMULADOS — modo demonstração, não refletem o estado real."


def interpret_corporate_workspace(
    payload: dict[str, Any], duration_ms: int | None = None
) -> list[CheckResult]:
    results: list[CheckResult] = []

    # 1. Unidades mapeadas (SMB)
    mappings = payload.get("smb_mappings")
    if isinstance(mappings, list):
        bad = [
            m
            for m in mappings
            if isinstance(m, dict)
            and str(m.get("status") or "").lower() not in ("ok", "mapped", "")
        ]
        if bad:
            names = ", ".join(f"{m.get('local_path') or ''} ({m.get('remote_path')})" for m in bad[:3])
            results.append(
                CheckResult.fail(
                    "corp.smb_shares",
                    "Pastas de rede mapeadas (SMB)",
                    f"{len(bad)} mapeamento(s) indisponível(is) ou desconectado(s): {names}.",
                    severity=Severity.HIGH,
                    remediation="Verifique VPN/rede e renove os tickets Kerberos (ou execute gpupdate) para reconectar o compartilhamento.",
                    evidence={"smb_mappings": mappings},
                    duration_ms=duration_ms,
                )
            )
        elif mappings:
            results.append(
                CheckResult.ok(
                    "corp.smb_shares",
                    "Pastas de rede mapeadas (SMB)",
                    f"{len(mappings)} unidade(s) de rede mapeada(s) e acessível(is).",
                    evidence={"smb_mappings": mappings},
                    duration_ms=duration_ms,
                )
            )
        else:
            results.append(
                CheckResult.ok(
                    "corp.smb_shares",
                    "Pastas de rede mapeadas (SMB)",
                    "Nenhuma unidade de rede mapeada nesta sessão.",
                    evidence={"smb_mappings": []},
                    duration_ms=duration_ms,
                )
            )
    else:
        results.append(
            CheckResult.inconclusive(
                "corp.smb_shares",
                "Pastas de rede mapeadas (SMB)",
                "Não foi possível consultar os mapeamentos SMB.",
                error_code="SMB_QUERY_FAILED",
                duration_ms=duration_ms,
            )
        )

    # 2. Entra ID / SSO (dsregcmd)
    sso = payload.get("sso_join")
    if isinstance(sso, dict) and sso:
        aad = str(sso.get("azureadjoined") or "").upper()
        dom = str(sso.get("domainjoined") or "").upper()
        prt = str(sso.get("azureadprt") or "").upper()
        if aad == "YES" and prt == "NO":
            results.append(
                CheckResult.warning(
                    "corp.sso_join",
                    "Ingresso Entra ID / SSO corporativo",
                    "Dispositivo ingressado no Entra ID, mas sem Primary Refresh Token (AzureAdPrt = NO); SSO no Microsoft 365/Teams pode falhar.",
                    severity=Severity.MEDIUM,
                    remediation="Peça ao usuário para bloquear e desbloquear a sessão do Windows (Win+L) ou refazer login na conta corporativa.",
                    evidence=sso,
                    duration_ms=duration_ms,
                )
            )
        else:
            mode_txt = f"Entra ID: {aad or 'NO'} · Domínio AD: {dom or 'NO'} · SSO PRT: {prt or 'N/A'}"
            results.append(
                CheckResult.ok(
                    "corp.sso_join",
                    "Ingresso Entra ID / SSO corporativo",
                    f"Estado de identidade do dispositivo verificado ({mode_txt}).",
                    evidence=sso,
                    duration_ms=duration_ms,
                )
            )
    else:
        results.append(
            CheckResult.inconclusive(
                "corp.sso_join",
                "Ingresso Entra ID / SSO corporativo",
                "Saída do dsregcmd indisponível neste endpoint.",
                error_code="DSREGCMD_EMPTY",
                duration_ms=duration_ms,
            )
        )

    # 3. Proxy & VPN
    pv = payload.get("proxy_vpn")
    if isinstance(pv, dict) and "error" not in pv:
        proxy_on = bool(pv.get("proxy_enabled"))
        proxy_srv = str(pv.get("proxy_server") or "")
        pac = str(pv.get("pac_url") or "")
        vpns = pv.get("active_vpn_adapters") or []
        vpn_txt = f"VPN ativa: {', '.join(vpns)}" if vpns else "Nenhuma VPN ativa detectada"
        if proxy_on:
            results.append(
                CheckResult.warning(
                    "corp.proxy_vpn",
                    "Proxy e túnel VPN",
                    f"Proxy manual ativo ({proxy_srv or 'sem endereço'}) · {vpn_txt}. Fora da rede da empresa, proxy fixo pode bloquear a internet.",
                    severity=Severity.LOW,
                    remediation="Confirme se o proxy manual é exigido pela política da empresa ou se ficou preso após desconectar da rede interna.",
                    evidence=pv,
                    duration_ms=duration_ms,
                )
            )
        else:
            pac_txt = f" · PAC automático: {pac}" if pac else ""
            results.append(
                CheckResult.ok(
                    "corp.proxy_vpn",
                    "Proxy e túnel VPN",
                    f"Sem proxy manual forçado{pac_txt} · {vpn_txt}.",
                    evidence=pv,
                    duration_ms=duration_ms,
                )
            )
    else:
        results.append(
            CheckResult.inconclusive(
                "corp.proxy_vpn",
                "Proxy e túnel VPN",
                "Não foi possível ler as configurações de proxy/VPN.",
                error_code="PROXY_QUERY_FAILED",
                duration_ms=duration_ms,
            )
        )

    # 4. Relógio / W32Time (dessincronização quebra Kerberos/AD e HTTPS)
    ts = payload.get("time_sync")
    if isinstance(ts, dict) and "error" not in ts:
        st = str(ts.get("w32time_status") or "")
        start_type = str(ts.get("w32time_start_type") or "")
        if start_type.lower() == "disabled":
            results.append(
                CheckResult.warning(
                    "corp.time_sync",
                    "Sincronização de horário (Kerberos / HTTPS)",
                    "Serviço de horário do Windows (W32Time) está desativado; diferença > 5 min bloqueia login no AD e certificados HTTPS.",
                    severity=Severity.MEDIUM,
                    remediation="Habilite o serviço W32Time e execute a ressincronização de horário.",
                    evidence=ts,
                    duration_ms=duration_ms,
                )
            )
        else:
            results.append(
                CheckResult.ok(
                    "corp.time_sync",
                    "Sincronização de horário (Kerberos / HTTPS)",
                    f"Serviço W32Time: {st} (inicialização {start_type}) · Fuso: {ts.get('timezone') or 'padrão'}.",
                    evidence=ts,
                    duration_ms=duration_ms,
                )
            )
    else:
        results.append(
            CheckResult.inconclusive(
                "corp.time_sync",
                "Sincronização de horário (Kerberos / HTTPS)",
                "Não foi possível verificar o serviço de horário.",
                error_code="TIME_QUERY_FAILED",
                duration_ms=duration_ms,
            )
        )

    # 5. Certificados digitais (e-CPF / e-CNPJ / VPN / Wi-Fi 802.1x)
    certs = payload.get("certificates")
    if isinstance(certs, list):
        expired = [c for c in certs if isinstance(c, dict) and int(c.get("days_left", 999)) < 0]
        expiring = [c for c in certs if isinstance(c, dict) and 0 <= int(c.get("days_left", 999)) <= 30]
        if expired:
            results.append(
                CheckResult.warning(
                    "corp.certificates",
                    "Certificados digitais do usuário",
                    f"{len(expired)} certificado(s) vencido(s) no cofre pessoal (ex.: {expired[0].get('subject')}).",
                    severity=Severity.MEDIUM,
                    remediation="Se for certificado e-CPF/e-CNPJ, VPN ou Wi-Fi corporativo em uso, providencie a renovação e remova o certificado antigo.",
                    evidence={"certificates": certs},
                    duration_ms=duration_ms,
                )
            )
        elif expiring:
            results.append(
                CheckResult.warning(
                    "corp.certificates",
                    "Certificados digitais do usuário",
                    f"{len(expiring)} certificado(s) vence(m) em até 30 dias (ex.: {expiring[0].get('subject')} em {expiring[0].get('days_left')} dia(s)).",
                    severity=Severity.LOW,
                    remediation="Agende a renovação preventiva do certificado digital.",
                    evidence={"certificates": certs},
                    duration_ms=duration_ms,
                )
            )
        else:
            results.append(
                CheckResult.ok(
                    "corp.certificates",
                    "Certificados digitais do usuário",
                    f"{len(certs)} certificado(s) verificado(s) sem vencimento crítico.",
                    evidence={"certificates": certs},
                    duration_ms=duration_ms,
                )
            )
    else:
        results.append(
            CheckResult.inconclusive(
                "corp.certificates",
                "Certificados digitais do usuário",
                "Não foi possível consultar o repositório de certificados do usuário.",
                error_code="CERT_QUERY_FAILED",
                duration_ms=duration_ms,
            )
        )

    return results


@register
class CorporateWorkspaceProcedure(Procedure):
    """Diagnóstico corporativo: SMB, Entra ID/SSO, Proxy/VPN, horário e certificados."""

    spec = ProcedureSpec(
        id="corporate.workspace",
        title="Ambiente corporativo (Pastas SMB, VPN/Proxy, SSO e Certificados)",
        category="Corporativo",
        summary="Verifica unidades de rede mapeadas, token SSO/Entra ID, proxy, VPN ativa, relógio Kerberos e validade de certificados.",
        description=(
            "Investiga falhas típicas de empresas: pastas mapeadas desconectadas, "
            "falha de autenticação única (Microsoft 365 / Entra ID PRT), proxy preso "
            "bloqueando navegação, túnel VPN, serviço de horário e certificados digitais "
            "(e-CPF, e-CNPJ, VPN) vencidos."
        ),
        capability=Capability.READ_ONLY,
        privilege=PrivilegeLevel.USER,
        risk_notes=(
            "Somente leitura: nenhuma credencial, token ou chave privada de certificado é lida.",
        ),
        prerequisites=("Sessão de usuário no Windows.",),
        expected_outcomes=(
            "Unidade SMB desconectada: falha confirmada.",
            "PRT ausente, proxy manual ativo ou certificado vencido/a vencer: alerta com orientação.",
        ),
        steps=(
            StepSpec("corp.smb_shares", "Pastas de rede mapeadas (SMB)", "Estado das unidades de rede mapeadas na sessão."),
            StepSpec("corp.sso_join", "Ingresso Entra ID / SSO corporativo", "Estado de ingresso em domínio/Entra ID e Primary Refresh Token."),
            StepSpec("corp.proxy_vpn", "Proxy e túnel VPN", "Proxy manual/PAC do usuário e adaptadores de VPN ativos."),
            StepSpec("corp.time_sync", "Sincronização de horário (Kerberos / HTTPS)", "Serviço W32Time e fuso horário."),
            StepSpec("corp.certificates", "Certificados digitais do usuário", "Datas de validade dos certificados em CurrentUser\\My."),
        ),
        version="1.0.0",
        tags=("corporativo", "smb", "pastas", "vpn", "proxy", "sso", "entra", "certificado", "kerberos"),
    )

    def build_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="corp.snapshot",
                title="Coleta de ambiente corporativo",
                fn=self._collect,
            )
        ]

    def build_demo_collectors(self) -> list[Collector]:
        def _demo(_ctx: ProbeContext) -> list[CheckResult]:
            sample = {
                "smb_mappings": [
                    {"local_path": "Z:", "remote_path": "\\\\srv-arquivos\\financeiro", "status": "Disconnected"},
                ],
                "sso_join": {"azureadjoined": "YES", "domainjoined": "YES", "azureadprt": "YES"},
                "proxy_vpn": {"proxy_enabled": False, "proxy_server": "", "pac_url": "", "active_vpn_adapters": []},
                "time_sync": {"w32time_status": "Running", "w32time_start_type": "Manual", "timezone": "E. South America Standard Time"},
                "certificates": [
                    {"subject": "AC Corporativa Usuario", "issuer": "ICP-Brasil", "expires_at": "2027-01-02", "days_left": 25},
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
                for item in interpret_corporate_workspace(sample, duration_ms=18)
            ]

        return [Collector(check_id="corp.demo", title="Ambiente corporativo (simulado)", fn=_demo)]

    def _collect(self, ctx: ProbeContext) -> list[CheckResult]:
        runner = PowerShellRunner()
        try:
            outcome = runner.run_script(script_path(_SCRIPT_NAME), {}, timeout_s=ctx.timeout_s)
        except CollectorError as exc:
            return [
                CheckResult.inconclusive(
                    step.id,
                    step.title,
                    "Não foi possível executar a coleta de ambiente corporativo.",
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
                    "A coleta corporativa retornou incompleta.",
                    error_code="POWERSHELL_FAILED",
                    duration_ms=outcome.duration_ms,
                )
                for step in self.spec.steps
            ]
        return interpret_corporate_workspace(outcome.payload, duration_ms=outcome.duration_ms)

