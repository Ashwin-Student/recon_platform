from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, JSON, Float, Text
from sqlalchemy.orm import relationship
from app.database import Base

class Program(Base):
    __tablename__ = "programs"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), unique=True, nullable=False)
    platform = Column(String(80), default="Self-Hosted")
    in_scope_regex = Column(JSON, nullable=False)
    out_of_scope_regex = Column(JSON, default=list)
    max_rate_limit = Column(Integer, default=10)
    created_at = Column(DateTime, default=datetime.utcnow)

    assets = relationship("Asset", back_populates="program", cascade="all, delete-orphan")
    hypotheses = relationship("Hypothesis", back_populates="program", cascade="all, delete-orphan")
    diff_events = relationship("DiffEvent", back_populates="program", cascade="all, delete-orphan")

class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    program_id = Column(Integer, ForeignKey("programs.id"), nullable=False)
    hostname = Column(String(255), unique=True, index=True, nullable=False)
    ip_address = Column(String(64), nullable=True)
    tech_stack = Column(JSON, default=list)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)

    program = relationship("Program", back_populates="assets")
    endpoints = relationship("Endpoint", back_populates="asset", cascade="all, delete-orphan")

class Endpoint(Base):
    __tablename__ = "endpoints"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    url = Column(Text, nullable=False)
    method = Column(String(16), default="GET")
    params = Column(JSON, default=list)
    status_code = Column(Integer, nullable=True)
    response_hash = Column(String(128), nullable=True)
    last_checked = Column(DateTime, default=datetime.utcnow)

    asset = relationship("Asset", back_populates="endpoints")
    hypotheses = relationship("Hypothesis", back_populates="endpoint", cascade="all, delete-orphan")

class DiffEvent(Base):
    __tablename__ = "diff_events"

    id = Column(Integer, primary_key=True, index=True)
    program_id = Column(Integer, ForeignKey("programs.id"), nullable=False)
    event_type = Column(String(64), nullable=False)
    target = Column(Text, nullable=False)
    previous_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    detected_at = Column(DateTime, default=datetime.utcnow)

    program = relationship("Program", back_populates="diff_events")

class Hypothesis(Base):
    __tablename__ = "hypotheses"

    id = Column(Integer, primary_key=True, index=True)
    program_id = Column(Integer, ForeignKey("programs.id"), nullable=False)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False)
    rule_id = Column(String(64), nullable=False)
    title = Column(String(200), nullable=False)
    category = Column(String(80), nullable=False)
    confidence = Column(Float, default=0.5)
    rationale = Column(Text, nullable=False)
    status = Column(String(32), default="open")
    created_at = Column(DateTime, default=datetime.utcnow)

    program = relationship("Program", back_populates="hypotheses")
    endpoint = relationship("Endpoint", back_populates="hypotheses")
    verifications = relationship("VerificationRun", back_populates="hypothesis", cascade="all, delete-orphan")

class VerificationRun(Base):
    __tablename__ = "verification_runs"

    id = Column(Integer, primary_key=True, index=True)
    hypothesis_id = Column(Integer, ForeignKey("hypotheses.id"), nullable=False)
    template_tags = Column(JSON, default=list)
    findings_count = Column(Integer, default=0)
    evidence = Column(JSON, default=list)  # list of {template_id, name, severity, matched_at, curl_command}
    executed_at = Column(DateTime, default=datetime.utcnow)

    hypothesis = relationship("Hypothesis", back_populates="verifications")
