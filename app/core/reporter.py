from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app import models

def build_program_report_data(db: Session, program: models.Program) -> dict:
    assets = db.query(models.Asset).filter(models.Asset.program_id == program.id).all()
    diffs = (
        db.query(models.DiffEvent)
        .filter(models.DiffEvent.program_id == program.id)
        .order_by(models.DiffEvent.detected_at.desc())
        .limit(50)
        .all()
    )
    hypotheses = (
        db.query(models.Hypothesis)
        .filter(models.Hypothesis.program_id == program.id)
        .order_by(models.Hypothesis.confidence.desc())
        .all()
    )

    verified_findings = []
    open_hypotheses = []
    for hyp in hypotheses:
        entry = {
            "id": hyp.id,
            "rule_id": hyp.rule_id,
            "title": hyp.title,
            "category": hyp.category,
            "confidence": hyp.confidence,
            "status": hyp.status,
            "endpoint_url": hyp.endpoint.url if hyp.endpoint else None,
            "rationale": hyp.rationale,
            "verifications": [
                {
                    "run_id": v.id,
                    "tags": v.template_tags,
                    "findings_count": v.findings_count,
                    "evidence": v.evidence,
                    "executed_at": v.executed_at.isoformat(),
                }
                for v in hyp.verifications
            ],
        }
        if hyp.status == "verified":
            verified_findings.append(entry)
        else:
            open_hypotheses.append(entry)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "program": {
            "id": program.id,
            "name": program.name,
            "platform": program.platform,
            "in_scope_regex": program.in_scope_regex,
            "out_of_scope_regex": program.out_of_scope_regex,
            "max_rate_limit": program.max_rate_limit,
        },
        "metrics": {
            "total_assets": len(assets),
            "total_endpoints": sum(len(a.endpoints) for a in assets),
            "recent_diffs": len(diffs),
            "verified_findings": len(verified_findings),
            "open_hypotheses": len(open_hypotheses),
        },
        "assets": [
            {
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "tech_stack": a.tech_stack,
                "endpoints": [
                    {
                        "url": ep.url,
                        "status_code": ep.status_code,
                        "params": ep.params,
                    }
                    for ep in a.endpoints
                ],
            }
            for a in assets
        ],
        "verified_findings": verified_findings,
        "open_hypotheses": open_hypotheses,
    }

def render_markdown_report(report_data: dict) -> str:
    prog = report_data["program"]
    metrics = report_data["metrics"]
    lines = [
        f"# Security Reconnaissance & Triage Report: {prog['name']}",
        f"**Platform:** {prog['platform']} | **Generated (UTC):** {report_data['generated_at']}",
        "",
        "## 1. Executive Summary",
        f"- **Discovered Assets:** {metrics['total_assets']}",
        f"- **Live Endpoints:** {metrics['total_endpoints']}",
        f"- **Verified Findings:** {metrics['verified_findings']}",
        f"- **Open Triage Hypotheses:** {metrics['open_hypotheses']}",
        f"- **Enforced Rate Limit:** {prog['max_rate_limit']} req/s",
        "",
        "## 2. Verified Findings",
    ]

    if not report_data["verified_findings"]:
        lines.append("_No verified findings recorded yet._")
    else:
        for item in report_data["verified_findings"]:
            lines.extend([
                f"### [{item['rule_id']}] {item['title']}",
                f"- **Target:** `{item['endpoint_url']}`",
                f"- **Category:** {item['category']} | **Confidence:** {item['confidence']}",
                f"- **Rationale:** {item['rationale']}",
            ])
            for run in item["verifications"]:
                for ev in run["evidence"]:
                    lines.extend([
                        f"- **Matched Template:** `{ev.get('template_id')}` ({ev.get('severity')})",
                        f"- **Reproduction:** `{ev.get('curl_command')}`",
                    ])
            lines.append("")

    lines.append("## 3. Open Review Hypotheses")
    if not report_data["open_hypotheses"]:
        lines.append("_No open hypotheses pending review._")
    else:
        for item in report_data["open_hypotheses"]:
            lines.extend([
                f"- **[{item['rule_id']}] {item['title']}** (`{item['endpoint_url']}`) — Confidence: `{item['confidence']}` | Status: `{item['status']}`",
            ])

    lines.extend(["", "## 4. Discovered Attack Surface"])
    for asset in report_data["assets"]:
        tech = ", ".join(asset["tech_stack"]) if asset["tech_stack"] else "None detected"
        lines.append(f"- **{asset['hostname']}** (`{asset['ip_address']}`) — Tech: {tech}")
        for ep in asset["endpoints"]:
            lines.append(f"  - `{ep['url']}` (HTTP {ep['status_code']})")

    return "\n".join(lines) + "\n"
