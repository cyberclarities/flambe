"""Version ordering per ecosystem, and OSV affected-range evaluation.

OSV describes affected versions two ways: an explicit `versions` list, and `ranges`
made of introduced / fixed / last_affected / limit events. We check the explicit list
first (exact and reliable), then evaluate ranges with the ecosystem's own ordering.
GIT ranges are commit hashes and can't be compared against a version string, so they
are skipped.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from functools import cmp_to_key
from typing import Any

from packaging.version import InvalidVersion, Version

Key = Any


class UnparseableVersion(ValueError):
    pass


# ------------------------------------------------------------------ generic


_TOKEN = re.compile(r"\d+|[a-zA-Z]+")


def _generic_key(v: str) -> Key:
    """Split into numeric and alpha runs. Numbers beat letters at the same position,
    so 1.0 > 1.0rc1, which is right for most ecosystems."""
    out = []
    for tok in _TOKEN.findall(v):
        if tok.isdigit():
            out.append((2, int(tok), ""))
        else:
            out.append((0, 0, tok.lower()))
    out.append((1, 0, ""))  # end marker sorts between letters (pre-release) and numbers
    return tuple(out)


# ------------------------------------------------------------------ semver


_SEMVER = re.compile(
    r"^v?(?P<core>\d+(?:\.\d+)*)(?:-(?P<pre>[0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?$"
)


def _semver_key(v: str) -> Key:
    m = _SEMVER.match(v.strip())
    if not m:
        raise UnparseableVersion(v)
    core = [int(x) for x in m.group("core").split(".")]
    while len(core) < 3:
        core.append(0)
    pre = m.group("pre")
    if pre is None:
        pre_key: tuple = ((1,),)  # release sorts after any pre-release
    else:
        parts = []
        for ident in pre.split("."):
            if ident.isdigit():
                parts.append((0, int(ident), ""))
            else:
                parts.append((1, 0, ident))
        pre_key = ((0,), tuple(parts))
    return (tuple(core), pre_key)


# ------------------------------------------------------------------ PyPI


def _pypi_key(v: str) -> Key:
    try:
        return Version(v)
    except InvalidVersion as e:
        raise UnparseableVersion(v) from e


# ------------------------------------------------------------------ Maven
# A practical subset of Maven's ComparableVersion: qualifiers alpha < beta < milestone
# < rc < snapshot < "" (release) < sp, numbers compare numerically, trailing zeros ignored.

_MAVEN_QUALIFIERS = {
    "alpha": 0, "a": 0, "beta": 1, "b": 1, "milestone": 2, "m": 2,
    "rc": 3, "cr": 3, "snapshot": 4, "": 5, "ga": 5, "final": 5, "release": 5, "sp": 6,
}


def _maven_key(v: str) -> Key:
    toks = re.findall(r"\d+|[a-zA-Z]+", v.lower())
    if not toks:
        raise UnparseableVersion(v)
    items: list[tuple] = []
    for t in toks:
        if t.isdigit():
            items.append(("n", int(t), ""))
        else:
            q = _MAVEN_QUALIFIERS.get(t)
            items.append(("q", 7, t) if q is None else ("q", q, ""))
    return _MavenKey(items)


def _maven_item_cmp(x: tuple | None, y: tuple | None) -> int:
    """Maven ComparableVersion item rules: a missing item equals 0 or the release
    qualifier; any number beats any qualifier."""
    if x is None and y is None:
        return 0
    if x is None:
        return -_maven_item_cmp(y, None)
    if y is None:
        if x[0] == "n":
            return 1 if x[1] > 0 else 0
        return (x[1] > 5) - (x[1] < 5)
    if x[0] != y[0]:
        return 1 if x[0] == "n" else -1
    a, b = x[1:], y[1:]
    return (a > b) - (a < b)


class _MavenKey:
    __slots__ = ("items",)

    def __init__(self, items: list[tuple]):
        self.items = items

    def _cmp(self, other: _MavenKey) -> int:
        a, b = self.items, other.items
        for i in range(max(len(a), len(b))):
            c = _maven_item_cmp(a[i] if i < len(a) else None, b[i] if i < len(b) else None)
            if c:
                return c
        return 0

    def __lt__(self, o): return self._cmp(o) < 0
    def __le__(self, o): return self._cmp(o) <= 0
    def __gt__(self, o): return self._cmp(o) > 0
    def __ge__(self, o): return self._cmp(o) >= 0
    def __eq__(self, o): return isinstance(o, _MavenKey) and self._cmp(o) == 0
    def __hash__(self): return 0  # equal keys can differ in form (1.0 == 1.0.0)


# ------------------------------------------------------------------ RubyGems


def _rubygems_key(v: str) -> Key:
    # Gem::Version: segments split on '.', letters start a pre-release, which sorts earlier.
    segs: list[tuple] = []
    for tok in re.findall(r"\d+|[a-zA-Z]+", v):
        segs.append((1, int(tok), "") if tok.isdigit() else (0, 0, tok.lower()))
    if not segs:
        raise UnparseableVersion(v)
    while segs and segs[-1] == (1, 0, ""):
        segs.pop()
    return _PaddedKey(segs, pad=(1, 0, ""))


class _PaddedKey:
    __slots__ = ("items", "pad")

    def __init__(self, items: list[tuple], pad: tuple):
        self.items, self.pad = items, pad

    def _cmp(self, o: _PaddedKey) -> int:
        n = max(len(self.items), len(o.items))
        for i in range(n):
            x = self.items[i] if i < len(self.items) else self.pad
            y = o.items[i] if i < len(o.items) else self.pad
            if x != y:
                return -1 if x < y else 1
        return 0

    def __lt__(self, o): return self._cmp(o) < 0
    def __le__(self, o): return self._cmp(o) <= 0
    def __gt__(self, o): return self._cmp(o) > 0
    def __ge__(self, o): return self._cmp(o) >= 0
    def __eq__(self, o): return isinstance(o, _PaddedKey) and self._cmp(o) == 0
    def __hash__(self): return hash(tuple(self.items))


# ------------------------------------------------------------------ NuGet


def _nuget_key(v: str) -> Key:
    # NuGet is SemVer 2 with an optional fourth numeric part; case-insensitive pre-release.
    m = re.match(r"^v?(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z.\-]+))?(?:\+.*)?$", v.strip())
    if not m:
        raise UnparseableVersion(v)
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) < 4:
        nums.append(0)
    pre = m.group(2)
    if pre is None:
        return (tuple(nums), ((1,),))
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in pre.split("."))
    return (tuple(nums), ((0,), parts))


# ------------------------------------------------------------------ registry


_KEYS: dict[str, Callable[[str], Key]] = {
    "PyPI": _pypi_key,
    "npm": _semver_key,
    "Go": _semver_key,
    "crates.io": _semver_key,
    "Hex": _semver_key,
    "Pub": _semver_key,
    "Packagist": _generic_key,
    "Maven": _maven_key,
    "RubyGems": _rubygems_key,
    "NuGet": _nuget_key,
}


def version_key(ecosystem: str, version: str, range_type: str = "ECOSYSTEM") -> Key:
    if range_type == "SEMVER":
        return _semver_key(version)
    fn = _KEYS.get(ecosystem)
    if fn is None:
        return _generic_key(version)
    return fn(version)


def compare(ecosystem: str, a: str, b: str, range_type: str = "ECOSYSTEM") -> int:
    ka, kb = version_key(ecosystem, a, range_type), version_key(ecosystem, b, range_type)
    return -1 if ka < kb else (1 if ka > kb else 0)


def sort_versions(ecosystem: str, versions: list[str]) -> list[str]:
    def c(a: str, b: str) -> int:
        try:
            return compare(ecosystem, a, b)
        except UnparseableVersion:
            return (a > b) - (a < b)

    return sorted(versions, key=cmp_to_key(c))


# ------------------------------------------------------------------ OSV evaluation


def _in_range(ecosystem: str, version: str, rng: dict) -> bool:
    rtype = rng.get("type", "ECOSYSTEM")
    if rtype == "GIT":
        return False
    events = rng.get("events") or []
    v = version_key(ecosystem, version, rtype)

    # Walk events in version order per the OSV spec. introduced "0" is the floor.
    keyed: list[tuple[Any, int, str]] = []
    for ev in events:
        for kind, order in (("introduced", 0), ("fixed", 1), ("last_affected", 2), ("limit", 3)):
            if kind in ev:
                val = ev[kind]
                if kind == "introduced" and val == "0":
                    keyed.append((None, order, kind))
                elif kind == "limit" and val == "*":
                    continue
                else:
                    keyed.append((version_key(ecosystem, val, rtype), order, kind))

    floor = [k for k in keyed if k[0] is None]
    rest = sorted((k for k in keyed if k[0] is not None), key=cmp_to_key(_cmp_event))
    affected = False
    for key, _order, kind in floor + rest:
        if kind == "introduced":
            if key is None or v >= key:
                affected = True
        elif kind == "fixed":
            if v >= key:
                affected = False
        elif kind == "last_affected":
            if v > key:
                affected = False
        elif kind == "limit":
            if v >= key:
                affected = False
    return affected


def _cmp_event(a: tuple, b: tuple) -> int:
    if a[0] < b[0]:
        return -1
    if a[0] > b[0]:
        return 1
    return a[1] - b[1]


def is_affected(ecosystem: str, version: str | None, ranges: list[dict], versions: list[str]) -> bool:
    """True when `version` is inside any affected range or the explicit versions list.

    An unparseable version never raises: it can still match the explicit list, and
    otherwise is treated as not affected (and the caller marks nothing). We would rather
    miss on garbage input than invent a finding.
    """
    if not version:
        return False
    if version in versions:
        return True
    if ecosystem == "Go":
        bare = version[1:] if version.startswith("v") else version
        if bare in versions or f"v{bare}" in versions:
            return True
    for rng in ranges or []:
        try:
            if _in_range(ecosystem, version, rng):
                return True
        except UnparseableVersion:
            continue
        except TypeError:
            # Mixed key types (e.g. a weird event value); skip the range rather than crash.
            continue
    return False
