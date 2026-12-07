import logging
from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List

from app.database import engine, get_db, Base, SessionLocal
from app import models, schemas
from app.core.scope import is_in_scope
from app.scanners.runner import execute_recon_pipeline
from app.scanners.parsers import ingest_recon_results

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Recon & Vulnerability Triage Platform", version="0.2.0")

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

async def _background_scan_task(program_id: int, seed_targets: List[str], passive_discovery: bool = True):
    db = SessionLocal()
    try:
        program = db.query(models.Program).filter(models.Program.id == program_id).first()
        if not program:
            return
        logger.info("Starting recon scan for program %s (%s)", program.id, program.name)
        raw_results = await execute_recon_pipeline(
            seed_targets=seed_targets,
            in_scope_rules=program.in_scope_regex,
            out_of_scope_rules=program.out_of_scope_regex,
            rate_limit=program.max_rate_limit,
            passive_discovery=passive_discovery,
        )
        summary = ingest_recon_results(db, program.id, raw_results)
        logger.info("Completed scan for program %s: %s", program.id, summary)
    except Exception:
        logger.exception("Recon scan failed for program %s", program_id)
    finally:
        db.close()

@app.post("/api/v1/programs/{program_id}/scan")
def trigger_scan(
    program_id: int,
    payload: schemas.ScanTriggerRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    program = db.query(models.Program).filter(models.Program.id == program_id).first()
    if not program:
        raise HTTPException(status_code=404, detail="Program not found")
    background_tasks.add_task(
        _background_scan_task, program.id, payload.seed_targets, payload.passive_discovery
    )
    return {
        "status": "queued",
        "program_id": program.id,
        "seed_targets": payload.seed_targets,
        "passive_discovery": payload.passive_discovery,
    }

@app.get("/api/v1/programs/{program_id}/assets", response_model=List[schemas.AssetResponse])
def list_program_assets(program_id: int, db: Session = Depends(get_db)):
    program = db.query(models.Program).filter(models.Program.id == program_id).first()
    if not program:
        raise HTTPException(status_code=404, detail="Program not found")
    return db.query(models.Asset).filter(models.Asset.program_id == program_id).all()
