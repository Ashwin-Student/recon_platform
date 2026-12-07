from app.core.scope import is_in_scope

IN_SCOPE = [r"^([a-z0-9-]+\.)*example\.com$", "10.10.0.0/16"]
OUT_OF_SCOPE = [r"^payments\.example\.com$", "10.10.99.5/32"]

def test_valid_subdomain_in_scope():
    assert is_in_scope("https://api.example.com/v1/users", IN_SCOPE, OUT_OF_SCOPE) is True

def test_excluded_subdomain_blocked():
    assert is_in_scope("https://payments.example.com/checkout", IN_SCOPE, OUT_OF_SCOPE) is False

def test_unrelated_domain_blocked():
    assert is_in_scope("https://evil-example.com", IN_SCOPE, OUT_OF_SCOPE) is False

def test_cidr_range_and_exclusion():
    assert is_in_scope("10.10.5.12", IN_SCOPE, OUT_OF_SCOPE) is True
    assert is_in_scope("10.10.99.5", IN_SCOPE, OUT_OF_SCOPE) is False

def test_empty_or_malformed_input():
    assert is_in_scope("", IN_SCOPE, OUT_OF_SCOPE) is False
