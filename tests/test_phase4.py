import asyncio
import pytest
from app.scanners.verifier import get_safe_tags_for_rule, run_controlled_nuclei

def test_rule_to_safe_tags_mapping():
    assert "swagger" in get_safe_tags_for_rule("API_DOCS_EXPOSED")
    assert "actuator" in get_safe_tags_for_rule("DEBUG_ACTUATOR_EXPOSED")
    assert get_safe_tags_for_rule("UNKNOWN_RULE") == ["exposure", "misconfig"]

def test_nuclei_blocks_out_of_scope_target():
    with pytest.raises(ValueError, match="Target blocked by scope guardrail"):
        asyncio.run(
            run_controlled_nuclei(
                target_url="https://unauthorized-external.org/swagger",
                in_scope_rules=[r"^([a-z0-9-]+\.)*example\.com$"],
                out_of_scope_rules=[],
                tags=["swagger"],
            )
        )
