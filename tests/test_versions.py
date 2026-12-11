import pytest

from flambe.versions import compare, is_affected, sort_versions


@pytest.mark.parametrize(
    "eco,a,b,expected",
    [
        ("npm", "1.2.3", "1.2.10", -1),
        ("npm", "1.0.0-rc.1", "1.0.0", -1),
        ("npm", "1.0.0-alpha", "1.0.0-alpha.1", -1),
        ("npm", "1.0.0-alpha.beta", "1.0.0-beta", -1),
        ("Go", "v1.4.0", "1.4.0", 0),
        ("PyPI", "2.25.0", "2.31.0", -1),
        ("PyPI", "1.0rc1", "1.0", -1),
        ("PyPI", "1.0.post1", "1.0", 1),
        ("Maven", "2.0-beta9", "2.0", -1),
        ("Maven", "2.14.1", "2.15.0", -1),
        ("Maven", "1.0", "1.0.0", 0),
        ("Maven", "1.0-SNAPSHOT", "1.0", -1),
        ("Maven", "1.0-rc1", "1.0-SNAPSHOT", -1),
        ("Maven", "1.0", "1.0-sp1", -1),
        ("RubyGems", "1.0.0.pre", "1.0.0", -1),
        ("RubyGems", "1.0", "1.0.0", 0),
        ("NuGet", "1.0.0.1", "1.0.0", 1),
        ("NuGet", "1.0.0-beta", "1.0.0", -1),
        ("Debian", "1.2a", "1.10", -1),
    ],
)
def test_ordering(eco, a, b, expected):
    assert compare(eco, a, b) == expected


def test_sort_versions():
    assert sort_versions("npm", ["1.10.0", "1.2.0", "1.2.0-rc.1"]) == ["1.2.0-rc.1", "1.2.0", "1.10.0"]


LOG4J = [
    {"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]},
    {"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]},
]


@pytest.mark.parametrize(
    "v,hit",
    [("2.14.1", True), ("2.15.0", False), ("2.16.0", False), ("2.0-beta9", True), ("2.3.0", True),
     ("2.3.1", False), ("2.5", False), ("1.2.17", False), ("2.0-beta8", False)],
)
def test_osv_ranges_maven(v, hit):
    assert is_affected("Maven", v, LOG4J, []) is hit


def test_last_affected_is_inclusive():
    r = [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.4.2"}]}]
    assert is_affected("npm", "1.4.2", r, [])
    assert not is_affected("npm", "1.4.3", r, [])
    assert not is_affected("npm", "0.9.0", r, [])


def test_introduced_zero_and_reintroduced():
    r = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}, {"introduced": "2.0.0"}, {"fixed": "2.1.0"}]}]
    assert is_affected("npm", "0.1.0", r, [])
    assert not is_affected("npm", "1.5.0", r, [])
    assert is_affected("npm", "2.0.5", r, [])
    assert not is_affected("npm", "2.1.0", r, [])


def test_events_out_of_order_still_work():
    r = [{"type": "ECOSYSTEM", "events": [{"fixed": "2.31.0"}, {"introduced": "2.3.0"}]}]
    assert is_affected("PyPI", "2.25.0", r, [])


def test_explicit_versions_list_and_git_ranges():
    git = [{"type": "GIT", "repo": "https://x", "events": [{"introduced": "abc"}, {"fixed": "def"}]}]
    assert not is_affected("PyPI", "1.0", git, [])
    assert is_affected("PyPI", "1.0", git, ["0.9", "1.0"])
    assert is_affected("Go", "v1.2.3", [], ["1.2.3"])


def test_garbage_version_never_raises():
    r = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]
    assert is_affected("PyPI", "not a version!!", r, []) is False
    assert is_affected("PyPI", None, r, []) is False
