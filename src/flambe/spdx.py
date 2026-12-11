"""SPDX 2.2 / 2.3 JSON and SPDX 3.0 JSON-LD parsing, validation and normalisation.

An uploaded SBOM is data only. We parse it with the standard JSON parser, check size
and nesting depth, and read fields. Nothing in it is executed or fetched.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from . import purl as purlmod

SUPPORTED_VERSIONS = {"SPDX-2.2", "SPDX-2.3"}


class SpdxError(ValueError):
    """A plain-language reason the file was rejected."""


@dataclass
class ParsedPackage:
    spdx_id: str
    name: str
    version: str | None
    purl: str  # always set; built or generic when the SBOM has none
    purl_type: str | None
    ecosystem: str | None
    osv_name: str
    unresolved: bool
    direct: bool | None
    license_declared: str | None


@dataclass
class ParsedSbom:
    spdx_version: str
    namespace: str | None
    name: str | None
    creators: list[str]
    created: datetime | None
    packages: list[ParsedPackage] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @property
    def unresolved_count(self) -> int:
        return sum(1 for p in self.packages if p.unresolved)


def _check_depth(obj, limit: int) -> None:
    stack = [(obj, 1)]
    while stack:
        cur, d = stack.pop()
        if d > limit:
            raise SpdxError(f"The JSON is nested more than {limit} levels deep.")
        if isinstance(cur, dict):
            stack.extend((v, d + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, d + 1) for v in cur)


def _parse_time(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _purl_from_refs(pkg: dict) -> str | None:
    for ref in pkg.get("externalRefs") or []:
        if not isinstance(ref, dict):
            continue
        cat = str(ref.get("referenceCategory", "")).upper().replace("_", "-")
        if ref.get("referenceType") == "purl" and cat in ("PACKAGE-MANAGER", "PACKAGE_MANAGER", ""):
            loc = ref.get("referenceLocator")
            if isinstance(loc, str) and loc.startswith("pkg:"):
                return loc
    return None


# Tools that omit purls often still encode the ecosystem in the SPDXID
# (GitHub: SPDXRef-npm-lodash-4.17.21, SPDXRef-pip-requests-2.31.0).
_SPDXID_HINTS = {
    "npm": "npm", "pip": "pypi", "pypi": "pypi", "maven": "maven", "go": "golang",
    "golang": "golang", "cargo": "cargo", "rubygems": "gem", "gem": "gem",
    "nuget": "nuget", "composer": "composer",
}


def _build_purl(pkg: dict, name: str, version: str | None) -> tuple[str, bool]:
    """Try to build a purl when the SBOM has none. Returns (purl, unresolved)."""
    spdx_id = str(pkg.get("SPDXID", ""))
    m = re.match(r"SPDXRef-([A-Za-z]+)-", spdx_id)
    ptype = _SPDXID_HINTS.get(m.group(1).lower()) if m else None
    if ptype is None and re.fullmatch(r"[\w.\-]+:[\w.\-]+", name):
        ptype = "maven"
    if ptype:
        if ptype == "maven" and ":" in name:
            ns, nm = name.split(":", 1)
        elif "/" in name:
            ns, nm = name.rsplit("/", 1)
        else:
            ns, nm = None, name
        p = purlmod.Purl(ptype, ns, nm, version)
        return purlmod.to_string(p), False
    supplier = str(pkg.get("supplier") or "")
    supplier = re.sub(r"^(Organization|Person):\s*", "", supplier).strip()
    if supplier.upper() == "NOASSERTION":
        supplier = ""
    ns = re.sub(r"[^\w.\-]+", "-", supplier).strip("-").lower() or None
    return purlmod.to_string(purlmod.Purl("generic", ns, name, version)), True


_V3_REL = {"dependsOn": "DEPENDS_ON", "contains": "CONTAINS"}


def _v3_to_v2(doc: dict) -> dict:
    """Map an SPDX 3.0 JSON-LD document onto the SPDX 2.x shape the rest of this module
    reads: packages with purls and versions, the root element(s), and dependency edges.
    Files, licenses and other element types carry nothing Flambe matches on."""
    graph = doc.get("@graph")
    if not isinstance(graph, list):
        raise SpdxError("'@graph' must be a list.")
    elems = [e for e in graph if isinstance(e, dict)]
    ci = next((e for e in elems if e.get("type") == "CreationInfo"), None)
    spec = str((ci or {}).get("specVersion") or "")
    if not spec.startswith("3.0"):
        raise SpdxError(f"Unsupported or missing specVersion {spec!r}. Flambe reads SPDX 3.0 JSON-LD.")
    by_id = {e["spdxId"]: e for e in elems if isinstance(e.get("spdxId"), str)}
    docs = [e for e in elems if e.get("type") in ("SpdxDocument", "software_Sbom")]
    roots = [r for d in docs for r in (d.get("rootElement") or []) if isinstance(r, str)]

    # Microsoft sbom-tool (4.x, -mi SPDX:3.0) departs from the spec in three ways
    # that matter here: external identifiers are separate graph elements referenced
    # by id, with type "purl"; relationship types are SPDX 2 style (DEPENDS_ON); and
    # the root comes from a DESCRIBES relationship, not rootElement. Accept both.
    def _ref(x):
        return by_id.get(x) if isinstance(x, str) else x

    def _rel_type(e):
        t = e.get("relationshipType")
        return _V3_REL.get(t) or (t if t in _V3_REL.values() else None)

    if not roots:
        for e in elems:
            if e.get("type") == "Relationship" and e.get("relationshipType") in ("describes", "DESCRIBES"):
                to = e.get("to")
                roots += [b for b in (to if isinstance(to, list) else [to])
                          if isinstance(b, str) and by_id.get(b, {}).get("type") == "software_Package"]

    packages = []
    for e in elems:
        if e.get("type") != "software_Package":
            continue
        purl = e.get("software_packageUrl")
        if not isinstance(purl, str):
            purl = next((x.get("identifier") for x in map(_ref, e.get("externalIdentifier") or [])
                         if isinstance(x, dict) and x.get("externalIdentifierType") in ("packageUrl", "purl")
                         and isinstance(x.get("identifier"), str)), None)
        supplier = by_id.get(e.get("suppliedBy")) if isinstance(e.get("suppliedBy"), str) else None
        packages.append({
            "SPDXID": e.get("spdxId"),
            "name": e.get("name"),
            "versionInfo": e.get("software_packageVersion"),
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": purl}] if isinstance(purl, str) else [],
            "supplier": f"Organization: {supplier.get('name')}" if supplier else None,
        })

    rels = []
    for e in elems:
        t = _rel_type(e) if e.get("type") == "Relationship" else None
        if t is None:
            continue
        to = e.get("to")
        for b in (to if isinstance(to, list) else [to]):
            rels.append({"spdxElementId": e.get("from"), "relationshipType": t, "relatedSpdxElement": b})

    creators = []
    for ref in (ci or {}).get("createdBy", []) + (ci or {}).get("createdUsing", []):
        a = by_id.get(ref) if isinstance(ref, str) else None
        if a and a.get("name"):
            kind = "Tool" if a.get("type") == "Tool" else ("Person" if a.get("type") == "Person" else "Organization")
            creators.append(f"{kind}: {a['name']}")

    top = docs[0] if docs else {}
    return {
        "spdxVersion": f"SPDX-{spec}",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": top.get("name"),
        "documentNamespace": top.get("spdxId"),
        "documentDescribes": roots,
        "creationInfo": {"created": (ci or {}).get("created"), "creators": creators},
        "packages": packages,
        "relationships": rels,
    }


def parse(data: bytes, max_depth: int = 64) -> ParsedSbom:
    try:
        doc = json.loads(data)
    except UnicodeDecodeError as e:
        raise SpdxError("The file is not UTF-8 text.") from e
    except json.JSONDecodeError as e:
        raise SpdxError(f"The file is not valid JSON (line {e.lineno}, column {e.colno}).") from e
    except RecursionError as e:
        raise SpdxError("The JSON is nested too deeply to read.") from e
    if not isinstance(doc, dict):
        raise SpdxError("The file is JSON, but not an SPDX document (top level is not an object).")
    _check_depth(doc, max_depth)
    original = doc
    if "@graph" in doc:
        doc = _v3_to_v2(doc)

    version = doc.get("spdxVersion")
    if version not in SUPPORTED_VERSIONS and not (original is not doc and version.startswith("SPDX-3.0")):
        if "bomFormat" in doc:
            raise SpdxError("This looks like CycloneDX. Flambe reads SPDX 2.2, 2.3 and 3.0 JSON for now.")
        raise SpdxError(
            f"Unsupported or missing spdxVersion {version!r}. Flambe reads SPDX-2.2 and SPDX-2.3 JSON, "
            "and SPDX 3.0 JSON-LD."
        )
    if doc.get("SPDXID") != "SPDXRef-DOCUMENT":
        raise SpdxError("SPDXID must be SPDXRef-DOCUMENT.")
    packages = doc.get("packages")
    if packages is None:
        packages = []
    if not isinstance(packages, list):
        raise SpdxError("'packages' must be a list.")
    ci = doc.get("creationInfo") or {}
    if not isinstance(ci, dict):
        raise SpdxError("'creationInfo' must be an object.")

    rels = [r for r in (doc.get("relationships") or []) if isinstance(r, dict)]

    roots: set[str] = set(x for x in (doc.get("documentDescribes") or []) if isinstance(x, str))
    for r in rels:
        if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES":
            roots.add(str(r.get("relatedSpdxElement")))
        if r.get("relatedSpdxElement") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBED_BY":
            roots.add(str(r.get("spdxElementId")))

    direct_ids: set[str] = set()
    has_dep_info = False
    for r in rels:
        t = r.get("relationshipType")
        a, b = str(r.get("spdxElementId")), str(r.get("relatedSpdxElement"))
        if t in ("DEPENDS_ON", "CONTAINS"):
            has_dep_info = True
            if a in roots:
                direct_ids.add(b)
        elif t in ("DEPENDENCY_OF",):
            has_dep_info = True
            if b in roots:
                direct_ids.add(a)

    parsed: list[ParsedPackage] = []
    seen: set[str] = set()
    for i, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            raise SpdxError(f"Package #{i + 1} is not an object.")
        spdx_id = pkg.get("SPDXID")
        name = pkg.get("name")
        if not isinstance(spdx_id, str) or not isinstance(name, str) or not name:
            raise SpdxError(f"Package #{i + 1} is missing SPDXID or name.")
        if spdx_id in roots:
            continue  # the thing being described (the app or image itself), not a dependency
        pver = pkg.get("versionInfo")
        pver = str(pver) if pver not in (None, "", "NOASSERTION") else None

        raw_purl = _purl_from_refs(pkg)
        unresolved = False
        p: purlmod.Purl | None = None
        if raw_purl:
            try:
                p = purlmod.parse(raw_purl)
            except purlmod.PurlError:
                p = None
        if p is None:
            built, unresolved = _build_purl(pkg, name, pver)
            p = purlmod.parse(built)
        if p.version is None and pver:
            p = purlmod.Purl(p.type, p.namespace, p.name, pver, p.qualifiers, p.subpath)
        # Qualifiers and subpath don't change identity for matching; drop them from the key.
        key = purlmod.to_string(purlmod.Purl(p.type, p.namespace, p.name, p.version))
        eco, osv_name = purlmod.osv_identity(p)
        if eco is None:
            unresolved = unresolved or p.type == "generic"
        if key in seen:
            continue
        seen.add(key)
        lic = pkg.get("licenseDeclared")
        parsed.append(
            ParsedPackage(
                spdx_id=spdx_id,
                name=name,
                version=p.version,
                purl=key,
                purl_type=p.type,
                ecosystem=eco,
                osv_name=osv_name,
                unresolved=unresolved,
                direct=(spdx_id in direct_ids) if has_dep_info and roots else None,
                license_declared=lic if isinstance(lic, str) and lic != "NOASSERTION" else None,
            )
        )

    creators = ci.get("creators") or []
    return ParsedSbom(
        spdx_version=version,
        namespace=doc.get("documentNamespace"),
        name=doc.get("name"),
        creators=[str(c) for c in creators] if isinstance(creators, list) else [],
        created=_parse_time(ci.get("created")),
        packages=parsed,
        raw=original,
    )
