"""Tests run against a real Postgres (jsonb, arrays, SKIP LOCKED and partial indexes
all matter). Point FLAMBE_TEST_DATABASE_URL at an empty database; the suite creates
and truncates its own tables. `docker compose -f docker-compose.test.yml run --rm tests`
does this for you."""

from __future__ import annotations

import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pyotp
import pytest

TEST_URL = os.environ.get(
    "FLAMBE_TEST_DATABASE_URL", "postgresql+psycopg://postgres@/flambe_test?host=/tmp/pg&port=5433"
)
os.environ["FLAMBE_DATABASE_URL"] = TEST_URL
os.environ["FLAMBE_COOKIE_SECURE"] = "false"
os.environ["FLAMBE_BASE_URL"] = "https://flambe.example.test"

FIX = Path(__file__).parent / "fixtures"

from sqlalchemy import text  # noqa: E402

from flambe.db import get_engine, new_session  # noqa: E402
from flambe.models import App, AppSource, Base, Role, User  # noqa: E402


@pytest.fixture(scope="session")
def engine():
    eng = get_engine()
    with eng.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    Base.metadata.create_all(eng)
    return eng


@pytest.fixture
def db(engine):
    names = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
    with engine.begin() as c:
        c.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    s = new_session()
    yield s
    s.close()


@pytest.fixture
def osv_records() -> list[dict]:
    return json.loads((FIX / "osv_records.json").read_text())


@pytest.fixture
def sbom_bytes() -> bytes:
    return (FIX / "github-payroll.spdx.json").read_bytes()


def sbom_variant(mutate) -> bytes:
    doc = json.loads((FIX / "github-payroll.spdx.json").read_text())
    mutate(doc)
    return json.dumps(doc).encode()


@pytest.fixture
def osv_dir(tmp_path, osv_records, monkeypatch) -> Path:
    """A local mirror of the OSV bucket layout, served via file:// URLs."""
    root = tmp_path / "osv"
    by_eco: dict[str, list[dict]] = {}
    for r in osv_records:
        for a in r["affected"]:
            by_eco.setdefault(a["package"]["ecosystem"], []).append(r)
    for eco, recs in by_eco.items():
        d = root / eco
        d.mkdir(parents=True)
        with zipfile.ZipFile(d / "all.zip", "w") as zf:
            for r in recs:
                zf.writestr(f"{r['id']}.json", json.dumps(r))
        (d / "modified_id.csv").write_text("")
    from flambe.config import get_settings

    monkeypatch.setattr(get_settings(), "osv_base_url", f"file://{root}")
    monkeypatch.setattr(get_settings(), "kev_url", f"file://{FIX / 'kev.json'}")
    monkeypatch.setattr(get_settings(), "epss_url", f"file://{FIX / 'epss.csv.gz'}")
    return root


@pytest.fixture
def loaded(db, osv_records, osv_dir):
    """Advisories and KEV loaded, as the worker would."""
    from flambe.feeds import kev, osv

    for eco in ("Maven", "PyPI", "npm"):
        osv.load_ecosystem(db, eco)
    kev.sync(db)
    return db


@pytest.fixture
def app_payroll(db) -> App:
    a = App(slug="payroll", name="Payroll API", source=AppSource.github, owner_team="Finance",
            internet_facing=True, expected_refresh_days=7)
    db.add(a)
    db.commit()
    return a


def make_user(db, username: str, role: Role, password: str = "correct horse battery staple",
              enrolled: bool = True) -> tuple[User, str]:
    from flambe.auth import passwords

    secret = pyotp.random_base32()
    u = User(username=username, role=role, password_hash=passwords.hash_password(password),
             totp_secret=secret if enrolled else None, totp_enrolled=enrolled)
    db.add(u)
    db.commit()
    return u, secret


def now() -> datetime:
    return datetime.now(timezone.utc)
