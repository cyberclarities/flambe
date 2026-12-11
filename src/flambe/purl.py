"""Package URL (purl) parsing, and the mapping from purl to OSV ecosystem and name.

The purl is the key that ties an SBOM package to an advisory. OSV names packages per
ecosystem (Maven is group:artifact, Go is the full module path, npm keeps its @scope),
so we translate once here and store the OSV-style name on the package row.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote

PURL_TYPE_TO_OSV = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "golang": "Go",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "composer": "Packagist",
    "pub": "Pub",
    "hex": "Hex",
    "swift": "SwiftURL",
}

OSV_TO_PURL_TYPE = {v: k for k, v in PURL_TYPE_TO_OSV.items()}


class PurlError(ValueError):
    pass


@dataclass(frozen=True)
class Purl:
    type: str
    namespace: str | None
    name: str
    version: str | None
    qualifiers: dict[str, str] = field(default_factory=dict)
    subpath: str | None = None

    def without_version(self) -> str:
        return to_string(Purl(self.type, self.namespace, self.name, None))

    def __str__(self) -> str:
        return to_string(self)


def parse(s: str) -> Purl:
    s = s.strip()
    if not s.startswith("pkg:"):
        raise PurlError(f"not a purl: {s!r}")
    rest = s[4:].lstrip("/")
    subpath = None
    if "#" in rest:
        rest, subpath = rest.split("#", 1)
        subpath = subpath.strip("/") or None
    qualifiers: dict[str, str] = {}
    if "?" in rest:
        rest, q = rest.split("?", 1)
        for pair in q.split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                qualifiers[k.lower()] = unquote(v)
    rest = rest.rstrip("/")
    if "/" not in rest:
        raise PurlError(f"purl has no name: {s!r}")
    ptype, remainder = rest.split("/", 1)
    ptype = ptype.lower()
    version = None
    # The version separator is the last '@', unless that '@' opens an npm scope.
    at = remainder.rfind("@")
    if at > 0 and remainder[at - 1] != "/":
        remainder, version = remainder[:at], unquote(remainder[at + 1 :])
    segments = [unquote(x) for x in remainder.split("/") if x]
    if not segments:
        raise PurlError(f"purl has no name: {s!r}")
    name = segments[-1]
    namespace = "/".join(segments[:-1]) or None
    if ptype == "pypi":
        name = normalize_pypi(name)
    if ptype == "npm" and namespace is None and name.startswith("@"):
        raise PurlError(f"npm scope without name: {s!r}")
    return Purl(ptype, namespace, name, version or None, qualifiers, subpath)


def to_string(p: Purl) -> str:
    ns = "/".join(quote(x, safe="@") for x in p.namespace.split("/")) + "/" if p.namespace else ""
    out = f"pkg:{p.type}/{ns}{quote(p.name, safe='')}"
    if p.version:
        out += "@" + quote(p.version, safe="+")
    if p.qualifiers:
        out += "?" + "&".join(f"{k}={quote(v, safe='')}" for k, v in sorted(p.qualifiers.items()))
    if p.subpath:
        out += "#" + p.subpath
    return out


def normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def osv_identity(p: Purl) -> tuple[str | None, str]:
    """(OSV ecosystem, OSV package name) for a purl. Ecosystem is None when OSV has no
    equivalent (e.g. generic), in which case the package is kept as inventory only."""
    eco = PURL_TYPE_TO_OSV.get(p.type)
    if p.type == "maven":
        name = f"{p.namespace}:{p.name}" if p.namespace else p.name
    elif p.type == "golang" or p.type == "composer":
        name = f"{p.namespace}/{p.name}" if p.namespace else p.name
    elif p.type == "npm":
        name = f"{p.namespace}/{p.name}" if p.namespace else p.name
    elif p.type == "pypi":
        name = normalize_pypi(p.name)
    else:
        name = f"{p.namespace}/{p.name}" if p.namespace else p.name
    return eco, name


def osv_package_name(ecosystem: str, name: str) -> str:
    """Normalise a package name as OSV publishes it, so lookups line up."""
    if ecosystem == "PyPI":
        return normalize_pypi(name)
    return name
