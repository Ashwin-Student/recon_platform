from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.database import Base
from app import models
from app.core.diff import process_scan_with_diff
from app.core.hypotheses import evaluate_program_hypotheses

def _get_test_db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine)()

def test_diff_engine_and_hypothesis_generation():
    db = _get_test_db()
    prog = models.Program(
        name="Unit Test Program",
        in_scope_regex=[r"^([a-z0-9-]+\.)*test\.local$"],
        out_of_scope_regex=[],
    )
    db.add(prog)
    db.commit()
    db.refresh(prog)

    scan_1 = {
        "dns_records": [{"host": "api.test.local", "a": ["10.0.0.5"]}],
        "http_records": [
            {
                "url": "https://api.test.local/swagger/index.html",
                "status_code": 200,
                "tech": ["Nginx"],
                "hash": {"body_sha256": "aaaa1111bbbb2222"},
            },
            {
                "url": "https://api.test.local/v1/orders?order_id=42",
                "status_code": 403,
                "tech": ["Nginx"],
                "hash": {"body_sha256": "cccc3333dddd4444"},
            },
        ],
    }
    res1 = process_scan_with_diff(db, prog.id, scan_1)
    assert res1["assets_created"] == 1
    assert res1["endpoints_created"] == 2
    assert res1["diff_events_logged"] == 3

    hyps_created = evaluate_program_hypotheses(db, prog.id)
    assert hyps_created == 2

    scan_2 = {
        "dns_records": [{"host": "api.test.local", "a": ["10.0.0.5"]}],
        "http_records": [
            {
                "url": "https://api.test.local/v1/orders?order_id=42",
                "status_code": 200,
                "tech": ["Nginx"],
                "hash": {"body_sha256": "eeee5555ffff6666"},
            }
        ],
    }
    res2 = process_scan_with_diff(db, prog.id, scan_2)
    assert res2["assets_created"] == 0
    assert res2["endpoints_created"] == 0
    assert res2["diff_events_logged"] == 2
