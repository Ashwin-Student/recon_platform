from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

class ProgramCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    platform: str = "Self-Hosted"
    in_scope_regex: List[str] = Field(..., min_length=1)
    out_of_scope_regex: List[str] = []
    max_rate_limit: int = Field(default=10, ge=1, le=100)

class ProgramResponse(ProgramCreate):
    id: int
    created_at: datetime

    class Config:
        from_attributes = True

class ScopeCheckRequest(BaseModel):
    program_id: int
    target: str

class ScopeCheckResponse(BaseModel):
    target: str
    in_scope: bool

class ScanTriggerRequest(BaseModel):
    seed_targets: List[str] = Field(..., min_length=1)
    passive_discovery: bool = True

class EndpointResponse(BaseModel):
    id: int
    url: str
    method: str
    params: List[str]
    status_code: Optional[int]
    response_hash: Optional[str]
    last_checked: datetime

    class Config:
        from_attributes = True

class AssetResponse(BaseModel):
    id: int
    hostname: str
    ip_address: Optional[str]
    tech_stack: List[str]
    first_seen: datetime
    last_seen: datetime
    endpoints: List[EndpointResponse] = []

    class Config:
        from_attributes = True

class DiffEventResponse(BaseModel):
    id: int
    event_type: str
    target: str
    previous_value: Optional[str]
    new_value: Optional[str]
    detected_at: datetime

    class Config:
        from_attributes = True

class HypothesisResponse(BaseModel):
    id: int
    endpoint_id: int
    rule_id: str
    title: str
    category: str
    confidence: float
    rationale: str
    status: str
    created_at: datetime

    class Config:
        from_attributes = True

class HypothesisStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(open|verified|false_positive)$")

class VerificationRunResponse(BaseModel):
    id: int
    hypothesis_id: int
    template_tags: List[str]
    findings_count: int
    evidence: List[Dict[str, Any]]
    executed_at: datetime

    class Config:
        from_attributes = True
