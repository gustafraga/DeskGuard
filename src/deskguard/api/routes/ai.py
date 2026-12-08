"""Rotas do Agente de IA com guardrails (/api/ai/*)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from deskguard.ai.engine import AIAssistant
from deskguard.ai.providers import DEFAULT_OLLAMA_URL, VALID_PROVIDERS, load_ai_config, save_ai_config
from deskguard.api.deps import CSRFDependency, get_database, get_settings
from deskguard.catalog import registry
from deskguard.config import Settings
from deskguard.domain.enums import AuditAction
from deskguard.storage import repository
from deskguard.storage.database import Database

router = APIRouter(prefix="/ai", tags=["ia"])


class AIConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=2, max_length=20)
    model: str = Field(default="", max_length=80)
    ollama_url: str = Field(default=DEFAULT_OLLAMA_URL, max_length=200)
    gemini_api_key: str | None = Field(default=None, max_length=300)


class AITriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    symptom: str = Field(min_length=1, max_length=600)


class AIExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    symptom: str = Field(default="", max_length=600)
    execution_ids: list[str] = Field(min_length=1, max_length=8)


@router.get("/status")
def ai_status(settings: Settings = Depends(get_settings)) -> dict:
    """Retorna o provedor de IA configurado sem jamais expor a chave de API."""
    cfg = load_ai_config(settings.data_dir)
    return {
        **cfg.public_dict(),
        "available_providers": list(VALID_PROVIDERS),
    }


@router.post("/config")
def update_ai_config(
    payload: AIConfigUpdateRequest,
    settings: Settings = Depends(get_settings),
    db: Database = Depends(get_database),
    _csrf: None = CSRFDependency,
) -> dict:
    try:
        cfg = save_ai_config(
            settings.data_dir,
            provider=payload.provider,
            model=payload.model,
            ollama_url=payload.ollama_url,
            gemini_api_key=payload.gemini_api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    with db.session() as session:
        repository.record_audit(
            session,
            action=AuditAction.AI_CONFIGURED,
            target=f"provider={cfg.provider} model={cfg.effective_model}",
            outcome="ok",
            details={"provider": cfg.provider, "model": cfg.effective_model},
        )
    return cfg.public_dict()


@router.post("/triage")
def ai_triage(
    payload: AITriageRequest,
    settings: Settings = Depends(get_settings),
    db: Database = Depends(get_database),
    _csrf: None = CSRFDependency,
) -> dict:
    registry.load_builtin_procedures()
    cfg = load_ai_config(settings.data_dir)
    assistant = AIAssistant(registry.list_specs(), config=cfg)
    plan = assistant.triage(payload.symptom)

    with db.session() as session:
        repository.record_audit(
            session,
            action=AuditAction.AI_TRIAGED,
            target=plan.intent_title,
            outcome=plan.source,
            details={
                "provider": plan.provider,
                "model": plan.model,
                "procedures": plan.procedures,
                "suggested_remediation": plan.suggested_remediation,
                "warnings": plan.warnings,
            },
        )
    return plan.to_dict()


@router.post("/explain")
def ai_explain(
    payload: AIExplainRequest,
    settings: Settings = Depends(get_settings),
    db: Database = Depends(get_database),
    _csrf: None = CSRFDependency,
) -> dict:
    registry.load_builtin_procedures()
    executions_data: list[dict] = []
    with db.session() as session:
        for exec_id in payload.execution_ids:
            row = repository.get_execution(session, exec_id)
            if row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Execução '{exec_id}' não encontrada.",
                )
            steps = repository.get_steps(session, exec_id)
            item = repository.execution_to_dict(row)
            item["steps"] = [repository.step_to_dict(step) for step in steps]
            executions_data.append(item)

    cfg = load_ai_config(settings.data_dir)
    assistant = AIAssistant(registry.list_specs(), config=cfg)
    explanation = assistant.explain(payload.symptom, executions_data)

    with db.session() as session:
        repository.record_audit(
            session,
            action=AuditAction.AI_EXPLAINED,
            target=",".join(e["procedure_id"] for e in executions_data),
            outcome=explanation.source,
            execution_id=executions_data[0]["id"],
            details={
                "provider": explanation.provider,
                "model": explanation.model,
                "guardrail_notes": explanation.guardrail_notes,
            },
        )
    return explanation.to_dict()

