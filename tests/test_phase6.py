from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.database import Base
from app import models
from app.core.reporter import build_program_report_data, render_markdown_report

def test_report_generation_json_and_markdown():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine)()

    prog = models.Program(
        name="Portfolio Demo Program",
        platform="Self-Hosted",
        in_scope_regex=[r"^([a-z0-9-]+\.)*example\.com$"],
        out_of_scope_regex=[],
        max_rate_limit=5,
    )
    db.add(prog)
    db.commit()
    db.refresh(prog)

    asset = models.Asset(program_id=prog.id, hostname="api.example.com", ip_address="93.184.216.34", tech_stack=["Nginx"])
    db.add(asset)
    db.flush()

    ep = models.Endpoint(asset_id=asset.id, url="https://api.example.com/swagger/index.html", status_code=200)
    db.add(ep)
    db.flush()

    hyp = models.Hypothesis(
        program_id=prog.id,
        endpoint_id=ep.id,
        rule_id="API_DOCS_EXPOSED",
        title="Exposed API Specification",
        category="Information Disclosure",
        confidence=0.85,
        rationale="Publicly reachable API docs.",
        status="verified",
    )
    db.add(hyp)
    db.commit()

    data = build_program_report_data(db, prog)
    assert data["metrics"]["total_assets"] == 1
    assert data["metrics"]["verified_findings"] == 1

    md = render_markdown_report(data)
    assert "# Security Reconnaissance & Triage Report: Portfolio Demo Program" in md
    assert "API_DOCS_EXPOSED" in md
