"""Camada de IA com guardrails do DeskGuard.

A IA nunca executa comandos livres: ela seleciona apenas procedimentos
somente leitura do catálogo para diagnosticar, sugere no máximo uma ação
corretiva catalogada (que continua exigindo confirmação humana) e explica os
resultados citando somente evidências efetivamente coletadas.
"""

from deskguard.ai.engine import AIAssistant, AIExplanation, AITriagePlan
from deskguard.ai.providers import load_ai_config, save_ai_config

__all__ = [
    "AIAssistant",
    "AIExplanation",
    "AITriagePlan",
    "load_ai_config",
    "save_ai_config",
]
