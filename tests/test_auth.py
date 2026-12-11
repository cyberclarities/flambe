import time
from datetime import datetime, timedelta, timezone

import pyotp
import pytest

from flambe.auth import passwords, tokens, totp
from flambe.auth.providers import LocalProvider, SignInError
from flambe.models import ApiToken, Role, TokenKind

from .conftest import make_user


def test_argon2id():
    h = passwords.hash_password("correct horse battery staple")
    assert h.startswith("$argon2id$")
    assert passwords.verify(h, "correct horse battery staple")
    assert not passwords.verify(h, "nope")
    assert not passwords.verify(None, "anything")
    with pytest.raises(passwords.WeakPassword):
        passwords.check_strength("short")


def test_lockout_after_repeated_failures(db):
    user, _ = make_user(db, "ana", Role.analyst)
    p = LocalProvider()
    for _ in range(5):
        with pytest.raises(SignInError):
            p.authenticate(db, "ana", "wrong password here")
    db.refresh(user)
    assert user.locked_until is not None
    # even the right password is refused while locked, with the same message
    with pytest.raises(SignInError) as e:
        p.authenticate(db, "ana", "correct horse battery staple")
    assert "locked" in str(e.value)
    user.locked_until = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()
    assert p.authenticate(db, "ANA", "correct horse battery staple").id == user.id


def test_unknown_user_same_message(db):
    with pytest.raises(SignInError) as e:
        LocalProvider().authenticate(db, "ghost", "whatever whatever")
    assert str(e.value).startswith("That username")


def test_totp_accepts_drift_and_blocks_replay():
    secret = pyotp.random_base32()
    t = pyotp.TOTP(secret)
    now = time.time()
    code = t.at(now)
    step = totp.verify(secret, code, None, now)
    assert step is not None
    assert totp.verify(secret, code, step, now) is None  # replay
    assert totp.verify(secret, t.at(now - 30), None, now) is not None  # one step of drift
    assert totp.verify(secret, t.at(now - 120), None, now) is None
    assert totp.verify(secret, "12345", None, now) is None
    assert "<svg" in totp.qr_svg(totp.provisioning_uri(secret, "ana", "Flambe"))


def test_tokens_hash_expiry_revoke(db, app_payroll):
    tok, plain = tokens.create(db, TokenKind.app_ingest, "payroll CI", app_id=app_payroll.id)
    db.commit()
    assert plain.startswith("flb_") and tok.token_hash != plain and plain not in tok.token_hash
    assert tokens.lookup(db, plain).id == tok.id
    assert tokens.lookup(db, plain + "x") is None
    assert tokens.lookup(db, "flb_nope_nope") is None
    tok.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()
    assert tokens.lookup(db, plain) is None
    tok.expires_at = datetime.now(timezone.utc) + timedelta(days=1)
    tokens.revoke(db, tok)
    db.commit()
    assert tokens.lookup(db, plain) is None
    with pytest.raises(ValueError):
        tokens.create(db, TokenKind.app_ingest, "no app")


def test_disabled_user_tokens_stop(db):
    u, _ = make_user(db, "dev", Role.developer)
    tok, plain = tokens.create(db, TokenKind.personal, "laptop", user_id=u.id)
    db.commit()
    assert tokens.lookup(db, plain) is not None
    u.is_active = False
    db.commit()
    assert tokens.lookup(db, plain) is None
    assert db.query(ApiToken).count() == 1
