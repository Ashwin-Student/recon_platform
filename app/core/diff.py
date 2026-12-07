from datetime import datetime
from urllib.parse import urlparse, parse_qs
from sqlalchemy.orm import Session
from app import models

def process_scan_with_diff(db: Session, program_id: int, pipeline_output: dict) -> dict:
    """Compare incoming recon results against stored state, log DiffEvents, and upsert records."""
    ip_map = {}
    for dns_item in pipeline_output.get("dns_records", []):
        host = dns_item.get("host", "").lower()
        ips = dns_item.get("a", [])
        if host and ips:
            ip_map[host] = ips[0]

    stats = {
        "assets_created": 0,
        "endpoints_created": 0,
        "diff_events_logged": 0,
    }

    for item in pipeline_output.get("http_records", []):
        raw_url = item.get("url")
        if not raw_url:
            continue

        parsed = urlparse(raw_url)
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            continue

        tech_list = item.get("tech", []) or []
        resolved_ip = ip_map.get(hostname) or item.get("host")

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
            stats["assets_created"] += 1

            db.add(models.DiffEvent(
                program_id=program_id,
                event_type="new_asset",
                target=hostname,
                previous_value=None,
                new_value=resolved_ip or "discovered",
            ))
            stats["diff_events_logged"] += 1
        else:
            asset.last_seen = datetime.utcnow()
            if resolved_ip:
                asset.ip_address = resolved_ip
            existing_tech = set(asset.tech_stack or [])
            added_tech = [t for t in tech_list if t not in existing_tech]
            if added_tech:
                asset.tech_stack = sorted(list(existing_tech.union(added_tech)))
                db.add(models.DiffEvent(
                    program_id=program_id,
                    event_type="tech_added",
                    target=hostname,
                    previous_value=",".join(sorted(existing_tech)),
                    new_value=",".join(added_tech),
                ))
                stats["diff_events_logged"] += 1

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
            db.flush()
            stats["endpoints_created"] += 1

            db.add(models.DiffEvent(
                program_id=program_id,
                event_type="new_endpoint",
                target=raw_url,
                previous_value=None,
                new_value=str(status_code),
            ))
            stats["diff_events_logged"] += 1
        else:
            if status_code is not None and endpoint.status_code != status_code:
                db.add(models.DiffEvent(
                    program_id=program_id,
                    event_type="status_change",
                    target=raw_url,
                    previous_value=str(endpoint.status_code),
                    new_value=str(status_code),
                ))
                stats["diff_events_logged"] += 1

            if body_hash and endpoint.response_hash and endpoint.response_hash != body_hash:
                db.add(models.DiffEvent(
                    program_id=program_id,
                    event_type="content_change",
                    target=raw_url,
                    previous_value=endpoint.response_hash[:16],
                    new_value=body_hash[:16],
                ))
                stats["diff_events_logged"] += 1

            endpoint.status_code = status_code
            endpoint.response_hash = body_hash
            endpoint.params = query_params
            endpoint.last_checked = datetime.utcnow()

    db.commit()
    return stats
