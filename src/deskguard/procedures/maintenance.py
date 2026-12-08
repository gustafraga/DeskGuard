"""Procedimentos de Manutenção do Sistema (ações modificadoras com confirmação)."""

from __future__ import annotations

import os
import subprocess

from deskguard.catalog.registry import register
from deskguard.collectors.base import Collector, ProbeContext
from deskguard.collectors.powershell import PowerShellRunner, script_path
from deskguard.collectors.python_stdlib import is_admin
from deskguard.domain.enums import Capability, PrivilegeLevel
from deskguard.domain.results import CheckResult
from deskguard.domain.spec import ProcedureSpec, StepSpec
from deskguard.errors import CollectorError
from deskguard.procedures.base import Procedure


@register
class FlushDnsProcedure(Procedure):
    """Limpeza do cache DNS do sistema (ipconfig /flushdns)."""

    spec = ProcedureSpec(
        id="maintenance.flush_dns",
        title="Limpar Cache DNS",
        category="Manutenção",
        summary="Executa ipconfig /flushdns para redefinir o cache de resolução de nomes.",
        description=(
            "Executa o comando nativo ipconfig /flushdns para limpar o cache DNS "
            "do Windows, resolvendo falhas pontuais de navegação e resolução de nomes."
        ),
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.USER,
        risk_notes=(
            "Redefine o cache local de resolução de nomes do Windows.",
            "Nenhuma configuração permanente de rede é alterada.",
        ),
        prerequisites=("Sistema operacional Windows.",),
        expected_outcomes=("Cache DNS limpo com sucesso.",),
        steps=(
            StepSpec(
                id="dns.flush",
                title="Redefinição do cache DNS",
                description="Execução de ipconfig /flushdns.",
            ),
        ),
        version="1.0.0",
        tags=("dns", "rede", "manutenção", "cache"),
    )

    def build_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="dns.flush",
                title="Limpar Cache DNS",
                description="Executa o comando ipconfig /flushdns.",
                fn=self._collect,
            )
        ]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="dns.flush",
                title="Limpar Cache DNS (Simulado)",
                description="Simulação de limpeza de cache DNS.",
                fn=lambda ctx: [
                    CheckResult.ok(
                        "dns.flush",
                        "Redefinição do cache DNS",
                        "Cache DNS limpo com sucesso (Simulado).",
                        evidence={"simulated": True},
                        simulated=True,
                    )
                ],
            )
        ]

    def _collect(self, ctx: ProbeContext) -> list[CheckResult]:
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            completed = subprocess.run(
                ["ipconfig", "/flushdns"],
                capture_output=True,
                timeout=ctx.timeout_s,
                creationflags=creation_flags,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [
                CheckResult.inconclusive(
                    "dns.flush",
                    "Redefinição do cache DNS",
                    "Não foi possível executar o comando ipconfig.",
                    error_code="COMMAND_UNAVAILABLE",
                    evidence={"detail": str(exc)},
                )
            ]

        stdout = completed.stdout.decode("utf-8", errors="replace").strip()
        stderr = completed.stderr.decode("utf-8", errors="replace").strip()
        if completed.returncode != 0:
            return [
                CheckResult.fail(
                    "dns.flush",
                    "Redefinição do cache DNS",
                    "O comando ipconfig /flushdns retornou erro.",
                    evidence={"returncode": completed.returncode, "stderr": stderr, "stdout": stdout},
                )
            ]

        return [
            CheckResult.ok(
                "dns.flush",
                "Redefinição do cache DNS",
                "Cache DNS limpo com sucesso.",
                evidence={"stdout": stdout},
            )
        ]


@register
class CleanTempFilesProcedure(Procedure):
    """Limpeza de arquivos temporários obsoletos do usuário e do sistema."""

    spec = ProcedureSpec(
        id="maintenance.clean_temp_files",
        title="Limpar Arquivos Temporários",
        category="Manutenção",
        summary="Remove arquivos temporários com mais de 7 dias para liberar espaço em disco.",
        description=(
            "Remove arquivos temporários sem modificação há mais de 7 dias nas pastas "
            "TEMP do usuário e Temp do Windows, preservando arquivos recentes e em uso."
        ),
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.USER,
        risk_notes=(
            "Apenas arquivos temporários com mais de 7 dias e não bloqueados em uso são removidos.",
            "Nenhum dado pessoal ou documento do usuário é afetado.",
        ),
        prerequisites=("Permissão de escrita nas pastas temporárias.",),
        expected_outcomes=("Arquivos temporários obsoletos removidos com sucesso.",),
        steps=(
            StepSpec(
                id="temp.clean",
                title="Limpeza de arquivos temporários",
                description="Varredura e remoção de arquivos com mais de 7 dias em %TEMP% e C:\\Windows\\Temp.",
            ),
        ),
        version="1.0.0",
        tags=("temporários", "disco", "limpeza", "manutenção"),
    )

    def build_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="temp.clean",
                title="Limpeza de Arquivos Temporários",
                description="Executa script de remoção de arquivos temporários obsoletos.",
                fn=self._collect,
            )
        ]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="temp.clean",
                title="Limpeza de Arquivos Temporários (Simulado)",
                description="Simulação de limpeza de temporários.",
                fn=lambda ctx: [
                    CheckResult.ok(
                        "temp.clean",
                        "Limpeza de arquivos temporários",
                        "Removidos 45 arquivos temporários (120 MB) - Simulado.",
                        evidence={"simulated": True, "cleaned_files": 45, "cleaned_mb": 120},
                        simulated=True,
                    )
                ],
            )
        ]

    def _collect(self, ctx: ProbeContext) -> list[CheckResult]:
        runner = PowerShellRunner()
        try:
            outcome = runner.run_script(
                script_path("clean_temp.ps1"),
                {},
                timeout_s=ctx.timeout_s,
            )
        except CollectorError as exc:
            return [
                CheckResult.inconclusive(
                    "temp.clean",
                    "Limpeza de arquivos temporários",
                    "Não foi possível executar a limpeza.",
                    error_code="POWERSHELL_UNAVAILABLE",
                    evidence={"detail": str(exc)},
                )
            ]

        if not outcome.ok:
            return [
                CheckResult.inconclusive(
                    "temp.clean",
                    "Limpeza de arquivos temporários",
                    "O script de limpeza não concluiu a execução.",
                    error_code="CLEAN_TEMP_INCOMPLETE",
                    evidence={"stderr": outcome.stderr},
                )
            ]

        data = outcome.payload.get("maintenance.temp", {})
        files = data.get("cleaned_files", 0)
        mb = data.get("cleaned_mb", 0)

        return [
            CheckResult.ok(
                "temp.clean",
                "Limpeza de arquivos temporários",
                f"Removidos {files} arquivo(s) temporário(s) com mais de 7 dias ({mb} MB liberados).",
                evidence=data,
            )
        ]


@register
class RestartSpoolerProcedure(Procedure):
    """Reinicia ou inicia o serviço Print Spooler (fila de impressão)."""

    spec = ProcedureSpec(
        id="maintenance.restart_spooler",
        title="Reiniciar Fila de Impressão (Spooler)",
        category="Manutenção",
        summary="Reinicia o serviço Print Spooler para destravar trabalhos ou recuperar impressão.",
        description=(
            "Inicia ou reinicia o serviço Spooler do Windows e verifica se ele voltou "
            "ao estado em execução. Requer privilégio administrativo e confirmação explícita."
        ),
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.ELEVATED,
        risk_notes=(
            "Interrompe momentaneamente impressões em andamento nesta máquina.",
            "Exige execução como Administrador para controlar serviços do Windows.",
        ),
        prerequisites=("DeskGuard executado com privilégios de Administrador.",),
        expected_outcomes=("Serviço Print Spooler em execução (Running).",),
        steps=(
            StepSpec(
                id="spooler.restart",
                title="Reinício do serviço Print Spooler",
                description="Reinicia ou inicia o serviço Spooler e confirma o estado final.",
            ),
        ),
        version="1.0.0",
        tags=("impressora", "spooler", "fila", "manutenção", "serviço"),
    )

    def build_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="spooler.restart",
                title="Reinício do serviço Print Spooler",
                description="Reinicia o serviço Spooler via PowerShell.",
                fn=self._collect,
            )
        ]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="spooler.restart",
                title="Reinício do serviço Print Spooler (Simulado)",
                description="Simulação de reinício do Spooler.",
                fn=lambda ctx: [
                    CheckResult.ok(
                        "spooler.restart",
                        "Reinício do serviço Print Spooler",
                        "Serviço Spooler reiniciado com sucesso (Running) - Simulado.",
                        evidence={
                            "simulated": True,
                            "service": "Spooler",
                            "before_status": "Running",
                            "after_status": "Running",
                        },
                        simulated=True,
                    )
                ],
            )
        ]

    def _collect(self, ctx: ProbeContext) -> list[CheckResult]:
        if not is_admin():
            return [
                CheckResult.inconclusive(
                    "spooler.restart",
                    "Reinício do serviço Print Spooler",
                    "Processo sem elevação administrativa; abra o DeskGuard como Administrador para reiniciar o serviço Spooler.",
                    error_code="ADMIN_REQUIRED",
                    evidence={"is_admin": False},
                )
            ]

        runner = PowerShellRunner()
        try:
            outcome = runner.run_script(
                script_path("restart_spooler.ps1"),
                {},
                timeout_s=ctx.timeout_s,
            )
        except CollectorError as exc:
            return [
                CheckResult.inconclusive(
                    "spooler.restart",
                    "Reinício do serviço Print Spooler",
                    "Não foi possível executar o script de reinício do Spooler.",
                    error_code="POWERSHELL_ERROR",
                    evidence={"detail": str(exc)},
                )
            ]

        data = outcome.payload.get("spooler", {})
        after_status = data.get("after_status")
        if not outcome.ok or after_status != "Running":
            return [
                CheckResult.fail(
                    "spooler.restart",
                    "Reinício do serviço Print Spooler",
                    f"O serviço Spooler não ficou em execução após a tentativa (estado: {after_status or 'desconhecido'}).",
                    remediation="Verifique no Gerenciador de Serviços se o Spooler está desativado ou falhando ao iniciar.",
                    evidence=data or {"stderr": outcome.stderr.strip()[:300]},
                )
            ]

        return [
            CheckResult.ok(
                "spooler.restart",
                "Reinício do serviço Print Spooler",
                f"Serviço Spooler em execução (antes: {data.get('before_status')}, depois: {after_status}).",
                evidence=data,
            )
        ]


def _run_native_cmd(
    cmd: list[str],
    *,
    timeout_s: float,
    check_id: str,
    title: str,
    ok_message: str,
    fail_message: str,
    stdin_bytes: bytes | None = None,
) -> list[CheckResult]:
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        completed = subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=True,
            timeout=timeout_s,
            creationflags=creation_flags,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [
            CheckResult.inconclusive(
                check_id,
                title,
                f"Não foi possível executar {cmd[0]}.",
                error_code="COMMAND_UNAVAILABLE",
                evidence={"detail": str(exc)},
            )
        ]

    stdout = completed.stdout.decode("utf-8", errors="replace").strip()[:400]
    stderr = completed.stderr.decode("utf-8", errors="replace").strip()[:400]
    if completed.returncode != 0:
        return [
            CheckResult.fail(
                check_id,
                title,
                fail_message,
                evidence={"returncode": completed.returncode, "stderr": stderr, "stdout": stdout},
            )
        ]
    return [CheckResult.ok(check_id, title, ok_message, evidence={"stdout": stdout})]


@register
class OptimizeMemoryProcedure(Procedure):
    """Otimiza memória RAM devolvendo páginas ociosas (Working Set Trim) sem fechar aplicativos."""

    spec = ProcedureSpec(
        id="maintenance.optimize_memory",
        title="Otimizar Memória RAM (PC Boost)",
        category="Manutenção",
        summary="Libera memória física ociosa dos processos da sessão sem fechar nenhum aplicativo.",
        description=(
            "Aciona a chamada nativa Win32 EmptyWorkingSet sobre os processos da sessão "
            "do usuário, devolvendo páginas de memória ociosas ao sistema operacional "
            "(mesmo mecanismo do PC Boost do Microsoft PC Manager)."
        ),
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.USER,
        risk_notes=(
            "Nenhum processo é encerrado e nenhum documento aberto é perdido.",
            "Processos ativos podem re-alocar memória normalmente conforme voltarem a ser usados.",
        ),
        prerequisites=("Sessão de usuário no Windows.",),
        expected_outcomes=("Páginas de memória ociosas devolvidas à RAM livre.",),
        steps=(StepSpec("memory.optimize", "Otimização de Working Set", "Trim de páginas ociosas de RAM."),),
        version="1.0.0",
        tags=("ram", "memória", "boost", "lento", "manutenção"),
    )

    def build_collectors(self) -> list[Collector]:
        return [Collector(check_id="memory.optimize", title="Otimizar Memória RAM", fn=self._collect)]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="memory.optimize",
                title="Otimizar Memória RAM (Simulado)",
                fn=lambda _ctx: [
                    CheckResult.ok(
                        "memory.optimize",
                        "Otimização de Working Set",
                        "Memória otimizada: ~420 MB liberados em 18 processos (Simulado).",
                        evidence={"simulated": True, "trimmed_processes": 18, "reclaimed_mb": 420.0},
                        simulated=True,
                    )
                ],
            )
        ]

    def _collect(self, ctx: ProbeContext) -> list[CheckResult]:
        runner = PowerShellRunner()
        try:
            outcome = runner.run_script(script_path("optimize_memory.ps1"), {}, timeout_s=ctx.timeout_s)
        except CollectorError as exc:
            return [
                CheckResult.inconclusive(
                    "memory.optimize",
                    "Otimização de Working Set",
                    "Não foi possível executar a otimização de memória.",
                    error_code="POWERSHELL_ERROR",
                    evidence={"detail": str(exc)},
                )
            ]
        data = outcome.payload.get("memory", {})
        if not outcome.ok:
            return [
                CheckResult.inconclusive(
                    "memory.optimize",
                    "Otimização de Working Set",
                    "O script de otimização não concluiu.",
                    error_code="MEMORY_TRIM_INCOMPLETE",
                )
            ]
        return [
            CheckResult.ok(
                "memory.optimize",
                "Otimização de Working Set",
                f"Memória otimizada em {data.get('trimmed_processes', 0)} processo(s) ({data.get('reclaimed_mb', 0)} MB devolvidos à RAM livre).",
                evidence=data,
            )
        ]


@register
class EmptyRecycleBinProcedure(Procedure):
    """Esvazia a Lixeira do usuário logado."""

    spec = ProcedureSpec(
        id="maintenance.empty_recycle_bin",
        title="Esvaziar Lixeira",
        category="Manutenção",
        summary="Esvazia os itens já excluídos na Lixeira do usuário para recuperar espaço em disco.",
        description="Executa Clear-RecycleBin na sessão atual para liberar imediatamente o espaço ocupado pela Lixeira.",
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.USER,
        risk_notes=("Os itens que já estavam na Lixeira são removidos permanentemente.",),
        prerequisites=("Sessão de usuário no Windows.",),
        expected_outcomes=("Lixeira esvaziada com sucesso.",),
        steps=(StepSpec("disk.recycle_bin", "Esvaziamento da Lixeira", "Executa Clear-RecycleBin."),),
        version="1.0.0",
        tags=("lixeira", "disco", "espaço", "limpeza", "manutenção"),
    )

    def build_collectors(self) -> list[Collector]:
        return [Collector(check_id="disk.recycle_bin", title="Esvaziar Lixeira", fn=self._collect)]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="disk.recycle_bin",
                title="Esvaziar Lixeira (Simulado)",
                fn=lambda _ctx: [
                    CheckResult.ok(
                        "disk.recycle_bin",
                        "Esvaziamento da Lixeira",
                        "Lixeira esvaziada com sucesso (Simulado).",
                        evidence={"simulated": True, "cleared": True},
                        simulated=True,
                    )
                ],
            )
        ]

    def _collect(self, ctx: ProbeContext) -> list[CheckResult]:
        runner = PowerShellRunner()
        try:
            outcome = runner.run_script(script_path("empty_recycle_bin.ps1"), {}, timeout_s=ctx.timeout_s)
        except CollectorError as exc:
            return [
                CheckResult.inconclusive(
                    "disk.recycle_bin",
                    "Esvaziamento da Lixeira",
                    "Não foi possível esvaziar a Lixeira.",
                    error_code="POWERSHELL_ERROR",
                    evidence={"detail": str(exc)},
                )
            ]
        if not outcome.ok:
            return [CheckResult.fail("disk.recycle_bin", "Esvaziamento da Lixeira", "Falha ao esvaziar a Lixeira.")]
        return [CheckResult.ok("disk.recycle_bin", "Esvaziamento da Lixeira", "Lixeira esvaziada com sucesso.", evidence={"cleared": True})]


@register
class ClearPrintQueueProcedure(Procedure):
    """Para o Spooler, apaga arquivos .SPL/.SHD corrompidos na pasta de spool e religa o serviço."""

    spec = ProcedureSpec(
        id="maintenance.clear_print_queue",
        title="Limpar Fila de Impressão Travada",
        category="Manutenção",
        summary="Remove documentos corrompidos (.SPL/.SHD) da pasta do Spooler quando só reiniciar não resolve.",
        description=(
            "Para o serviço Spooler, limpa os arquivos pendentes em System32\\spool\\PRINTERS "
            "e inicia novamente o Spooler. Exige privilégios de Administrador."
        ),
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.ELEVATED,
        risk_notes=(
            "Cancela permanentemente os trabalhos de impressão que estavam presos na fila local.",
            "Requer DeskGuard aberto como Administrador.",
        ),
        prerequisites=("Privilégios de Administrador.",),
        expected_outcomes=("Pasta de spool limpa e serviço Spooler em execução.",),
        steps=(StepSpec("spooler.clear_queue", "Limpeza da fila de impressão", "Remoção de trabalhos presos e reinício do Spooler."),),
        version="1.0.0",
        tags=("impressora", "fila", "spooler", "travado", "manutenção"),
    )

    def build_collectors(self) -> list[Collector]:
        return [Collector(check_id="spooler.clear_queue", title="Limpar Fila de Impressão", fn=self._collect)]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="spooler.clear_queue",
                title="Limpar Fila de Impressão (Simulado)",
                fn=lambda _ctx: [
                    CheckResult.ok(
                        "spooler.clear_queue",
                        "Limpeza da fila de impressão",
                        "Removidos 4 arquivos de spool travados; Spooler ativo (Simulado).",
                        evidence={"simulated": True, "removed_spool_files": 4, "after_status": "Running"},
                        simulated=True,
                    )
                ],
            )
        ]

    def _collect(self, ctx: ProbeContext) -> list[CheckResult]:
        if not is_admin():
            return [
                CheckResult.inconclusive(
                    "spooler.clear_queue",
                    "Limpeza da fila de impressão",
                    "Processo sem elevação administrativa; abra o DeskGuard como Administrador para limpar a pasta de spool.",
                    error_code="ADMIN_REQUIRED",
                    evidence={"is_admin": False},
                )
            ]
        runner = PowerShellRunner()
        try:
            outcome = runner.run_script(script_path("clear_print_queue.ps1"), {}, timeout_s=ctx.timeout_s)
        except CollectorError as exc:
            return [
                CheckResult.inconclusive(
                    "spooler.clear_queue",
                    "Limpeza da fila de impressão",
                    "Não foi possível executar o script de limpeza da fila.",
                    error_code="POWERSHELL_ERROR",
                    evidence={"detail": str(exc)},
                )
            ]
        data = outcome.payload.get("spool_queue", {})
        if not outcome.ok or data.get("after_status") != "Running":
            return [
                CheckResult.fail(
                    "spooler.clear_queue",
                    "Limpeza da fila de impressão",
                    "A limpeza da fila falhou ou o Spooler não voltou a iniciar.",
                    evidence=data,
                )
            ]
        return [
            CheckResult.ok(
                "spooler.clear_queue",
                "Limpeza da fila de impressão",
                f"Fila limpa ({data.get('removed_spool_files', 0)} arquivo(s) removido(s)) e Spooler em execução.",
                evidence=data,
            )
        ]


@register
class UpdateGroupPolicyProcedure(Procedure):
    """Atualiza as Políticas de Grupo (gpupdate /target:user /force)."""

    spec = ProcedureSpec(
        id="maintenance.gpupdate",
        title="Atualizar Políticas de Grupo (GPO)",
        category="Manutenção",
        summary="Executa gpupdate para reaplicar mapeamentos de pasta, impressoras e políticas do domínio.",
        description=(
            "Executa gpupdate /target:user /force /wait:0 para atualizar políticas do "
            "usuário no Active Directory sem forçar logoff imediato."
        ),
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.USER,
        risk_notes=("Reaplica políticas corporativas do usuário atual; não reinicia nem encerra a sessão.",),
        prerequisites=("Estação conectada à rede/VPN do domínio para contatar o Domain Controller.",),
        expected_outcomes=("Políticas de usuário atualizadas com sucesso.",),
        steps=(StepSpec("ad.gpupdate", "Atualização de GPO", "Executa gpupdate /target:user /force."),),
        version="1.0.0",
        tags=("gpo", "gpupdate", "ad", "domínio", "pastas", "manutenção"),
    )

    def build_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="ad.gpupdate",
                title="Atualização de GPO",
                fn=lambda ctx: _run_native_cmd(
                    ["gpupdate", "/target:user", "/force", "/wait:0"],
                    timeout_s=ctx.timeout_s,
                    check_id="ad.gpupdate",
                    title="Atualização de Políticas de Grupo (GPO)",
                    ok_message="Comando gpupdate concluído para as políticas do usuário.",
                    fail_message="Não foi possível atualizar as políticas de grupo (verifique VPN/conexão com o domínio).",
                    stdin_bytes=b"N\r\n",
                ),
            )
        ]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="ad.gpupdate",
                title="Atualização de GPO (Simulado)",
                fn=lambda _ctx: [
                    CheckResult.ok(
                        "ad.gpupdate",
                        "Atualização de Políticas de Grupo (GPO)",
                        "Políticas de usuário atualizadas com êxito (Simulado).",
                        evidence={"simulated": True},
                        simulated=True,
                    )
                ],
            )
        ]


@register
class PurgeKerberosProcedure(Procedure):
    """Limpa os tickets Kerberos da sessão (klist purge) para corrigir erro de acesso em pastas de rede."""

    spec = ProcedureSpec(
        id="maintenance.purge_kerberos",
        title="Renovar Tickets de Rede (Kerberos)",
        category="Manutenção",
        summary="Executa klist purge para descartar tickets expirados após troca de senha ou mudança de grupo AD.",
        description=(
            "Executa klist purge na sessão atual. O Windows solicitará um novo ticket "
            "transparentemente ao Domain Controller no próximo acesso a pastas ou sistemas internos."
        ),
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.USER,
        risk_notes=("Descarta apenas o cache de tickets Kerberos em memória da sessão atual.",),
        prerequisites=("Sessão Windows.",),
        expected_outcomes=("Cache de tickets Kerberos limpo.",),
        steps=(StepSpec("ad.klist_purge", "Limpeza de tickets Kerberos", "Executa klist purge."),),
        version="1.0.0",
        tags=("kerberos", "klist", "pastas", "smb", "ad", "senha", "manutenção"),
    )

    def build_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="ad.klist_purge",
                title="Limpeza de tickets Kerberos",
                fn=lambda ctx: _run_native_cmd(
                    ["klist", "purge"],
                    timeout_s=ctx.timeout_s,
                    check_id="ad.klist_purge",
                    title="Renovação de tickets Kerberos",
                    ok_message="Tickets Kerberos da sessão limpos; novos tickets serão emitidos no próximo acesso.",
                    fail_message="O comando klist purge retornou erro.",
                ),
            )
        ]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="ad.klist_purge",
                title="Limpeza de tickets Kerberos (Simulado)",
                fn=lambda _ctx: [
                    CheckResult.ok(
                        "ad.klist_purge",
                        "Renovação de tickets Kerberos",
                        "Tickets Kerberos descartados com sucesso (Simulado).",
                        evidence={"simulated": True},
                        simulated=True,
                    )
                ],
            )
        ]


@register
class ResyncTimeProcedure(Procedure):
    """Força a ressincronização do relógio do Windows (w32tm /resync)."""

    spec = ProcedureSpec(
        id="maintenance.resync_time",
        title="Ressincronizar Relógio do Windows (NTP)",
        category="Manutenção",
        summary="Sincroniza o horário do sistema (w32tm /resync) para corrigir erros de login AD e HTTPS.",
        description=(
            "Inicia o serviço W32Time se necessário e executa w32tm /resync para alinhar "
            "o relógio da estação ao servidor NTP/domínio. Exige privilégio de Administrador."
        ),
        capability=Capability.MODIFYING,
        privilege=PrivilegeLevel.ELEVATED,
        risk_notes=("Ajusta o relógio do sistema para a hora oficial do servidor NTP configurado.",),
        prerequisites=("DeskGuard executado como Administrador.",),
        expected_outcomes=("Relógio sincronizado com o servidor de horário.",),
        steps=(StepSpec("time.resync", "Ressincronização NTP", "Executa w32tm /resync."),),
        version="1.0.0",
        tags=("relógio", "hora", "ntp", "w32tm", "kerberos", "https", "manutenção"),
    )

    def build_collectors(self) -> list[Collector]:
        def _run(ctx: ProbeContext) -> list[CheckResult]:
            if not is_admin():
                return [
                    CheckResult.inconclusive(
                        "time.resync",
                        "Ressincronização NTP",
                        "Processo sem elevação administrativa; abra o DeskGuard como Administrador para ressincronizar o relógio.",
                        error_code="ADMIN_REQUIRED",
                        evidence={"is_admin": False},
                    )
                ]
            subprocess.run(
                ["sc.exe", "start", "w32time"],
                capture_output=True,
                timeout=8.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
                check=False,
            )
            return _run_native_cmd(
                ["w32tm", "/resync"],
                timeout_s=ctx.timeout_s,
                check_id="time.resync",
                title="Ressincronização NTP",
                ok_message="Relógio do Windows ressincronizado com sucesso.",
                fail_message="Não foi possível sincronizar com o servidor de horário.",
            )

        return [Collector(check_id="time.resync", title="Ressincronização NTP", fn=_run)]

    def build_demo_collectors(self) -> list[Collector]:
        return [
            Collector(
                check_id="time.resync",
                title="Ressincronização NTP (Simulado)",
                fn=lambda _ctx: [
                    CheckResult.ok(
                        "time.resync",
                        "Ressincronização NTP",
                        "Relógio sincronizado com o servidor NTP (Simulado).",
                        evidence={"simulated": True},
                        simulated=True,
                    )
                ],
            )
        ]
