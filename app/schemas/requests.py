from typing import Literal, Optional, List, Dict, Any
from pydantic import BaseModel, Field, field_validator


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    source: Literal["user_input", "external_document", "chatbot_input"] = "user_input"
    external_content: Optional[str] = Field(default=None, max_length=20000)
    history: Optional[List[Dict[str, str]]] = Field(default=None, max_length=50)

    @field_validator("text")
    @classmethod
    def validate_text(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Text cannot be empty or whitespace")
        return value

    @field_validator("external_content")
    @classmethod
    def validate_external_content(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and not value.strip():
            raise ValueError("External content cannot be empty or whitespace")
        return value


class AdminMetricsResponse(BaseModel):
    total_analyzed: int
    allowed_count: int
    flagged_count: int
    blocked_count: int
    model_version: str
    uptime_seconds: float
