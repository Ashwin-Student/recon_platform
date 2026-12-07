import logging
from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List

from app.database import engine, get_db, Base, SessionLocal
from app import models, schemas
from app.core.scope import is_in_scope
from app.core.diff import process_scan_with_diff
from app.core.hypotheses import evaluate_program_hypotheses
from app.scanners.runner import execute_recon_pipeline
from app.scanners.verifier import get_safe_tags_for_rule, run_controlled_nuclei

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Recon & Vulnerability Triage Platform", version="0.4.0")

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
        diff_summary = process_scan_with_diff(db, program.id, raw_results)
        new_hypotheses = evaluate_program_hypotheses(db, program.id)
        logger.info(
            "Completed scan for program %s: %s | hypotheses_created=%d",
            program.id,
            diff_summary,
            new_hypotheses,
        )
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

@app.get("/api/v1/programs/{program_id}/diffs", response_model=List[schemas.DiffEventResponse])
def list_program_diffs(program_id: int, db: Session = Depends(get_db)):
    program = db.query(models.Program).filter(models.Program.id == program_id).first()
    if not program:
        raise HTTPException(status_code=404, detail="Program not found")
    return (
        db.query(models.DiffEvent)
        .filter(models.DiffEvent.program_id == program_id)
        .order_by(models.DiffEvent.detected_at.desc())
        .all()
    )

@app.get("/api/v1/programs/{program_id}/hypotheses", response_model=List[schemas.HypothesisResponse])
def list_program_hypotheses(program_id: int, db: Session = Depends(get_db)):
    program = db.query(models.Program).filter(models.Program.id == program_id).first()
    if not program:
        raise HTTPException(status_code=404, detail="Program not found")
    return (
        db.query(models.Hypothesis)
        .filter(models.Hypothesis.program_id == program_id)
        .order_by(models.Hypothesis.confidence.desc())
        .all()
    )

@app.patch("/api/v1/hypotheses/{hypothesis_id}", response_model=schemas.HypothesisResponse)
def update_hypothesis_status(
    hypothesis_id: int,
    payload: schemas.HypothesisStatusUpdate,
    db: Session = Depends(get_db),
):
    hyp = db.query(models.Hypothesis).filter(models.Hypothesis.id == hypothesis_id).first()
    if not hyp:
        raise HTTPException(status_code=404, detail="Hypothesis not found")
    hyp.status = payload.status
    db.commit()
    db.refresh(hyp)
    return hyp

@app.post("/api/v1/hypotheses/{hypothesis_id}/verify", response_model=schemas.VerificationRunResponse)
async def verify_hypothesis(hypothesis_id: int, db: Session = Depends(get_db)):
    hyp = db.query(models.Hypothesis).filter(models.Hypothesis.id == hypothesis_id).first()
    if not hyp:
        raise HTTPException(status_code=404, detail="Hypothesis not found")

    program = hyp.program
    endpoint = hyp.endpoint
    tags = get_safe_tags_for_rule(hyp.rule_id)

    try:
        findings = await run_controlled_nuclei(
            target_url=endpoint.url,
            in_scope_rules=program.in_scope_regex,
            out_of_scope_rules=program.out_of_scope_regex,
            tags=tags,
            rate_limit=program.max_rate_limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    if findings:
        hyp.status = "verified"

    run_record = models.VerificationRun(
        hypothesis_id=hyp.id,
        template_tags=tags,
        findings_count=len(findings),
        evidence=findings,
    )
    db.add(run_record)
    db.commit()
    db.refresh(run_record)
    return run_record

@app.get("/api/v1/hypotheses/{hypothesis_id}/verifications", response_model=List[schemas.VerificationRunResponse])
def list_hypothesis_verifications(hypothesis_id: int, db: Session = Depends(get_db)):
    hyp = db.query(models.Hypothesis).filter(models.Hypothesis.id == hypothesis_id).first()
    if not hyp:
        raise HTTPException(status_code=404, detail="Hypothesis not found")
    return db.query(models.VerificationRun).filter(models.VerificationRun.hypothesis_id == hypothesis_id).all()

from fastapi.responses import PlainTextResponse
from app.core.reporter import build_program_report_data, render_markdown_report

@app.get("/api/v1/programs/{program_id}/report")
def export_program_report(program_id: int, format: str = "json", db: Session = Depends(get_db)):
    program = db.query(models.Program).filter(models.Program.id == program_id).first()
    if not program:
        raise HTTPException(status_code=404, detail="Program not found")
    report_data = build_program_report_data(db, program)
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(content=render_markdown_report(report_data), media_type="text/markdown")
    return report_data

from fastapi.responses import FileResponse

@app.get("/", include_in_schema=False)
def serve_dashboard():
    return FileResponse("app/static/index.html")
