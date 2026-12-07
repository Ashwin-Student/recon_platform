import asyncio
import json
import logging
from typing import List, Dict, Any
from app.core.scope import is_in_scope

logger = logging.getLogger(__name__)

async def _run_command(cmd: List[str], stdin_data: str = "", timeout: int = 60) -> List[Dict[str, Any]]:
    """Execute a CLI binary safely without shell=True and parse JSONL output."""
    logger.info("Executing CLI: %s", " ".join(cmd))
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE if stdin_data else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(input=stdin_data.encode() if stdin_data else None),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        logger.warning("Command timed out after %ss: %s", timeout, " ".join(cmd))
        return []

    results = []
    for line in stdout.decode(errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            results.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return results

async def run_subfinder(root_domain: str) -> List[str]:
    records = await _run_command(
        [
            "/opt/pd-bin/subfinder",
            "-d", root_domain,
            "-timeout", "10",
            "-max-time", "1",
            "-silent",
            "-json",
        ],
        timeout=45,
    )
    return list({r.get("host", "").lower().strip() for r in records if r.get("host")})

async def run_dnsx(hosts: List[str]) -> List[Dict[str, Any]]:
    if not hosts:
        return []
    return await _run_command(
        ["/opt/pd-bin/dnsx", "-r", "/etc/resolv.conf", "-silent", "-a", "-resp", "-json"],
        stdin_data="\n".join(hosts),
        timeout=30,
    )

async def run_httpx(targets: List[str], rate_limit: int = 10) -> List[Dict[str, Any]]:
    if not targets:
        return []
    cmd = [
        "/opt/pd-bin/httpx",
        "-silent",
        "-td",
        "-status-code",
        "-title",
        "-hash", "sha256",
        "-rl", str(rate_limit),
        "-json",
    ]
    return await _run_command(cmd, stdin_data="\n".join(targets), timeout=45)

async def execute_recon_pipeline(
    seed_targets: List[str],
    in_scope_rules: List[str],
    out_of_scope_rules: List[str],
    rate_limit: int = 10,
    passive_discovery: bool = True,
) -> Dict[str, Any]:
    """Run passive discovery -> scope filter -> DNS resolution -> HTTP probing."""
    discovered_hosts = set()
    for seed in seed_targets:
        clean_seed = seed.strip().lower()
        if is_in_scope(clean_seed, in_scope_rules, out_of_scope_rules):
            discovered_hosts.add(clean_seed)
            if passive_discovery:
                subs = await run_subfinder(clean_seed)
                logger.info("Subfinder found %d hosts for %s", len(subs), clean_seed)
                for sub in subs:
                    if is_in_scope(sub, in_scope_rules, out_of_scope_rules):
                        discovered_hosts.add(sub)

    scoped_hosts = sorted(discovered_hosts)
    logger.info("Running dnsx on %d in-scope hosts", len(scoped_hosts))
    dns_records = await run_dnsx(scoped_hosts)

    live_hosts = [r["host"] for r in dns_records if r.get("host")] or scoped_hosts
    logger.info("Running httpx on %d hosts", len(live_hosts))
    http_records = await run_httpx(live_hosts, rate_limit=rate_limit)
    logger.info("Httpx returned %d live HTTP records", len(http_records))

    return {
        "scoped_hosts": scoped_hosts,
        "dns_records": dns_records,
        "http_records": http_records,
    }
