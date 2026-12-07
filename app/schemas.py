from pydantic import BaseModel, Field
from typing import List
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
