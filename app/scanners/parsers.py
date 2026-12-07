from datetime import datetime
from urllib.parse import urlparse, parse_qs
from sqlalchemy.orm import Session
from app import models

def ingest_recon_results(db: Session, program_id: int, pipeline_output: dict) -> dict:
    """Upsert normalized assets and endpoints into PostgreSQL."""
    ip_map = {}
    for dns_item in pipeline_output.get("dns_records", []):
        host = dns_item.get("host", "").lower()
        ips = dns_item.get("a", [])
        if host and ips:
            ip_map[host] = ips[0]

    assets_upserted = 0
    endpoints_upserted = 0

    for item in pipeline_output.get("http_records", []):
        raw_url = item.get("url")
        if not raw_url:
            continue

        parsed = urlparse(raw_url)
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            continue

        tech_list = item.get("tech", []) or []
        resolved_ip = item.get("host") or ip_map.get(hostname)

        asset = db.query(models.Asset).filter(models.Asset.hostname == hostname).first()
        if not asset:
            asset = models.Asset(
                program_id=program_id,
                hostname=hostname,
                ip_address=resolved_ip,
                tech_stack=tech_list,
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
            )
            db.add(asset)
            db.flush()
            assets_upserted += 1
        else:
            asset.last_seen = datetime.utcnow()
            if resolved_ip:
                asset.ip_address = resolved_ip
            if tech_list:
                asset.tech_stack = sorted(list(set((asset.tech_stack or []) + tech_list)))

        query_params = sorted(list(parse_qs(parsed.query).keys()))
        status_code = item.get("status_code")
        body_hash = (item.get("hash") or {}).get("body_sha256")

        endpoint = (
            db.query(models.Endpoint)
            .filter(models.Endpoint.asset_id == asset.id, models.Endpoint.url == raw_url)
            .first()
        )
        if not endpoint:
            endpoint = models.Endpoint(
                asset_id=asset.id,
                url=raw_url,
                method="GET",
                params=query_params,
                status_code=status_code,
                response_hash=body_hash,
                last_checked=datetime.utcnow(),
            )
            db.add(endpoint)
            endpoints_upserted += 1
        else:
            endpoint.status_code = status_code
            endpoint.response_hash = body_hash
            endpoint.params = query_params
            endpoint.last_checked = datetime.utcnow()

    db.commit()
    return {"assets_created": assets_upserted, "endpoints_created": endpoints_upserted}
