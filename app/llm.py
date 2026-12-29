"""Model adapter. The agent only needs `classify(message)` to pick an intent, so tests run offline.

OfflineModel is deterministic (keyword rules). BedrockModel classifies with the Bedrock Converse API
when ZTA_MODEL_PROVIDER=bedrock. Whatever the model says, the tool is still chosen by the gateway's
policy decision, and writes are never started from model text.
"""

from __future__ import annotations

from typing import Protocol

from app.config import Settings

INTENTS = ("read_ledger", "read_report", "export_report", "general")


class IntentModel(Protocol):
    name: str

    def classify(self, message: str) -> str: ...


class OfflineModel:
    name = "offline-rules-v1"
    _keywords = {
        "export_report": ("export", "download", "send out", "email"),  # checked first: writes must not hide behind reads
        "read_ledger": ("ledger", "balance", "account total"),
        "read_report": ("report", "variance", "summary"),
    }

    def classify(self, message: str) -> str:
        text = message.lower()
        for intent, words in self._keywords.items():
            if any(word in text for word in words):
                return intent
        return "general"


class BedrockModel:  # pragma: no cover - needs AWS credentials; not exercised by unit tests
    name = "bedrock"

    def __init__(self, settings: Settings) -> None:
        import boto3

        self._client = boto3.client("bedrock-runtime", region_name=settings.aws_region)
        self._model_id = settings.bedrock_model_id

    def classify(self, message: str) -> str:
        prompt = f"Classify the internal request as one of {', '.join(INTENTS)}. Reply with the label only.\n\n{message}"
        resp = self._client.converse(
            modelId=self._model_id,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 20, "temperature": 0},
        )
        label = resp["output"]["message"]["content"][0]["text"].strip().lower()
        return label if label in INTENTS else "general"


def build_model(settings: Settings) -> IntentModel:
    if settings.model_provider == "bedrock":
        return BedrockModel(settings)
    return OfflineModel()
