from typing import Literal

from pydantic import BaseModel, Field

from ml.config import MAX_URL_LENGTH

Mode = Literal["url_only", "url_dns"]


class AnalyzeRequest(BaseModel):
    # a little slack so defanged input still reaches the real length check
    url: str = Field(min_length=1, max_length=MAX_URL_LENGTH + 100)
    mode: Mode = "url_only"
    enable_whois: bool = False


class Reason(BaseModel):
    feature: str
    description: str
    value: float | None
    direction: Literal["raises", "lowers"]
    contribution: float


class AnalyzeResponse(BaseModel):
    scan_id: int
    timestamp: str
    url: str
    defanged_url: str
    registrable_domain: str
    verdict: Literal["Authentic", "Suspicious", "Phishing"]
    risk_score: int
    meta_probability: float
    base_probabilities: dict[str, float]
    mode_requested: Mode
    mode_used: Mode
    dns_status: str
    top_reasons: list[Reason]
    explanation_method: str
    features_grouped: dict[str, dict[str, float | None]]
    thresholds: dict[str, float]
    warnings: list[str]
    is_synthetic_smoke_test: bool
    latency_ms: float
