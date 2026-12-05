from app.engine.sanitizer import find_secrets, redact, shannon_entropy


def test_detects_provider_tokens_and_assignments():
    code = (
        'AWS_KEY = "AKIAQ3EGWXYZ7PLMNB4T"\n'
        'db_password = "Hx81kLmq92Zs"\n'
        'url = "postgresql://app:S3cr3tPw@db:5432/app"\n'
    )
    kinds = {h.kind for h in find_secrets(code)}
    assert "AWS access key id" in kinds
    assert "Credentials in connection string" in kinds
    assert any(h.line == 2 for h in find_secrets(code))


def test_placeholders_and_env_lookups_are_not_secrets():
    code = (
        'password = "changeme"\n'
        'api_key = "<your-api-key>"\n'
        'token = os.environ["TOKEN"]\n'
        'secret = "${SECRET}"\n'
    )
    assert find_secrets(code) == []


def test_redaction_preserves_lines_and_parses():
    import ast
    code = 'import os\nSECRET_KEY = "f3b9c1d27e8a4d6b9e0c5a7f2d1b8e46"\nCONTACT = "alice@example.org"\n'
    hits = find_secrets(code)
    out = redact(code, hits)
    assert out.count("\n") == code.count("\n")
    assert "f3b9c1d27e8a4d6b9e0c5a7f2d1b8e46" not in out
    assert "alice@example.org" not in out
    assert "REDACTED_SECRET_" in out
    ast.parse(out)


def test_entropy():
    assert shannon_entropy("aaaaaaaa") == 0
    assert shannon_entropy("f3b9c1d27e8a4d6b") > 3.0
