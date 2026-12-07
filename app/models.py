from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship
from app.database import Base

class Program(Base):
    __tablename__ = "programs"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), unique=True, nullable=False)
    platform = Column(String(50), default="Self-Hosted")
    in_scope_regex = Column(JSONB, nullable=False)
    out_of_scope_regex = Column(JSONB, default=list)
    max_rate_limit = Column(Integer, default=10)
    created_at = Column(DateTime, default=datetime.utcnow)

    assets = relationship("Asset", back_populates="program", cascade="all, delete-orphan")

class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    program_id = Column(Integer, ForeignKey("programs.id"), nullable=False)
    hostname = Column(String(255), unique=True, nullable=False, index=True)
    ip_address = Column(String(45))
    tech_stack = Column(JSONB, default=list)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)

    program = relationship("Program", back_populates="assets")
    endpoints = relationship("Endpoint", back_populates="asset", cascade="all, delete-orphan")

class Endpoint(Base):
    __tablename__ = "endpoints"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    url = Column(Text, nullable=False)
    method = Column(String(10), default="GET")
    params = Column(JSONB, default=list)
    status_code = Column(Integer)
    response_hash = Column(String(64))
    last_checked = Column(DateTime, default=datetime.utcnow)

    asset = relationship("Asset", back_populates="endpoints")
    hypotheses = relationship("Hypothesis", back_populates="endpoint", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="endpoint", cascade="all, delete-orphan")

class Hypothesis(Base):
    __tablename__ = "hypotheses"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False)
    predicted_vuln_type = Column(String(100), nullable=False)
    confidence_score = Column(Float, default=0.5)
    matched_rule = Column(String(100))
    created_at = Column(DateTime, default=datetime.utcnow)

    endpoint = relationship("Endpoint", back_populates="hypotheses")

class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"), nullable=False)
    vuln_type = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    cvss_vector = Column(String(100))
    evidence_log = Column(Text)
    triage_status = Column(String(30), default="Pending")
    created_at = Column(DateTime, default=datetime.utcnow)

    endpoint = relationship("Endpoint", back_populates="findings")
