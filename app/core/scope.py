import ipaddress
import re
from urllib.parse import urlparse

def extract_host(target: str) -> str:
    raw = target.strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    return (parsed.hostname or "").lower().strip()

def _matches_rule(host: str, rule: str) -> bool:
    try:
        network = ipaddress.ip_network(rule, strict=False)
        ip = ipaddress.ip_address(host)
        return ip in network
    except ValueError:
        pass

    try:
        return bool(re.search(rule, host, re.IGNORECASE))
    except re.error:
        return False

def is_in_scope(target: str, in_scope_rules: list[str], out_of_scope_rules: list[str]) -> bool:
    host = extract_host(target)
    if not host:
        return False

    if any(_matches_rule(host, rule) for rule in out_of_scope_rules):
        return False

    return any(_matches_rule(host, rule) for rule in in_scope_rules)
