from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List

from app.database import engine, get_db, Base
from app import models, schemas
from app.core.scope import is_in_scope

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Recon & Vulnerability Triage Platform", version="0.1.0")

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/api/v1/programs", response_model=schemas.ProgramResponse)
def create_program(program: schemas.ProgramCreate, db: Session = Depends(get_db)):
    existing = db.query(models.Program).filter(models.Program.name == program.name).first()
    if existing:
        raise HTTPException(status_code=400, detail="Program name already exists")
    db_program = models.Program(**program.model_dump())
    db.add(db_program)
    db.commit()
    db.refresh(db_program)
    return db_program

@app.get("/api/v1/programs", response_model=List[schemas.ProgramResponse])
def list_programs(db: Session = Depends(get_db)):
    return db.query(models.Program).all()

@app.post("/api/v1/scope/check", response_model=schemas.ScopeCheckResponse)
def check_target_scope(payload: schemas.ScopeCheckRequest, db: Session = Depends(get_db)):
    program = db.query(models.Program).filter(models.Program.id == payload.program_id).first()
    if not program:
        raise HTTPException(status_code=404, detail="Program not found")
    allowed = is_in_scope(payload.target, program.in_scope_regex, program.out_of_scope_regex)
    return {"target": payload.target, "in_scope": allowed}
