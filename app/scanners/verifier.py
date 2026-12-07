import asyncio
import json
import logging
from urllib.parse import urlparse
from typing import List, Dict, Any
from app.core.scope import is_in_scope

logger = logging.getLogger(__name__)

RULE_TO_NUCLEI_TAGS = {
    "API_DOCS_EXPOSED": ["swagger", "openapi", "exposure"],
    "DEBUG_ACTUATOR_EXPOSED": ["actuator", "misconfig", "exposure"],
    "ADMIN_PORTAL_SURFACE": ["panel", "login", "exposure"],
    "IDOR_CANDIDATE_PARAMS": ["exposure", "misconfig"],
    "SSRF_REDIRECT_PARAMS": ["redirect", "misconfig"],
}

def get_safe_tags_for_rule(rule_id: str) -> List[str]:
    return RULE_TO_NUCLEI_TAGS.get(rule_id, ["exposure", "misconfig"])

async def run_controlled_nuclei(
    target_url: str,
    in_scope_rules: List[str],
    out_of_scope_rules: List[str],
    tags: List[str],
    rate_limit: int = 5,
    timeout: int = 120,
) -> List[Dict[str, Any]]:
    """Run non-intrusive, tag-scoped Nuclei verification against a single in-scope URL."""
    parsed = urlparse(target_url)
    hostname = (parsed.hostname or "").lower()
    if not hostname or not is_in_scope(hostname, in_scope_rules, out_of_scope_rules):
        raise ValueError(f"Target blocked by scope guardrail: {target_url}")

    safe_tags = ",".join(tags) if tags else "exposure,misconfig"
    cmd = [
        "/opt/pd-bin/nuclei",
        "-u", target_url,
        "-tags", safe_tags,
        "-etags", "dos,fuzz,intrusive,bruteforce",
        "-severity", "low,medium,high,critical",
        "-rl", str(min(rate_limit, 10)),
        "-c", "2",
        "-silent",
        "-jsonl",
    ]
    logger.info("Running controlled Nuclei verification: %s", " ".join(cmd))

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        logger.warning("Nuclei verification timed out for %s", target_url)
        return []

    findings = []
    for line in stdout.decode(errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
            info = raw.get("info") or {}
            findings.append({
                "template_id": raw.get("template-id"),
                "name": info.get("name"),
                "severity": info.get("severity"),
                "matched_at": raw.get("matched-at"),
                "curl_command": raw.get("curl-command"),
            })
        except json.JSONDecodeError:
            continue

    return findings
