import json

import pytest

from flambe import spdx

from .conftest import FIX


def test_parse_github_sbom():
    doc = spdx.parse((FIX / "github-payroll.spdx.json").read_bytes())
    assert doc.spdx_version == "SPDX-2.3"
    names = {p.osv_name: p for p in doc.packages}
    # the described root package (the app itself) is not a dependency
    assert "example/payroll" not in names and len(doc.packages) == 6
    log4j = names["org.apache.logging.log4j:log4j-core"]
    assert log4j.ecosystem == "Maven" and log4j.version == "2.14.1" and log4j.direct is True
    assert log4j.license_declared == "Apache-2.0"
    assert names["requests"].purl == "pkg:pypi/requests@2.25.0"
    # no purl, but the SPDXID says npm: purl is built, not unresolved
    mini = names["minimist"]
    assert mini.purl == "pkg:npm/minimist@1.2.5" and not mini.unresolved and mini.direct is False
    acme = names["acme-corp/AcmeLib"]
    assert acme.unresolved and acme.ecosystem is None and acme.purl == "pkg:generic/acme-corp/AcmeLib@3.1"
    assert doc.unresolved_count == 1


@pytest.mark.parametrize(
    "data,msg",
    [
        (b"{not json", "not valid JSON"),
        (b"[]", "not an SPDX document"),
        (json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}).encode(), "CycloneDX"),
        (json.dumps({"spdxVersion": "SPDX-3.0", "SPDXID": "SPDXRef-DOCUMENT"}).encode(), "Unsupported"),
        (json.dumps({"spdxVersion": "SPDX-2.3", "SPDXID": "x"}).encode(), "SPDXRef-DOCUMENT"),
        (json.dumps({"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [{"name": "x"}]}).encode(),
         "missing SPDXID"),
        (b"\xff\xfe\x00", "UTF-8"),
    ],
)
def test_rejections_are_plain(data, msg):
    with pytest.raises(spdx.SpdxError, match=msg):
        spdx.parse(data)


def test_depth_limit():
    deep = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "x": {}}
    cur = deep["x"]
    for _ in range(100):
        cur["y"] = {}
        cur = cur["y"]
    with pytest.raises(spdx.SpdxError, match="nested"):
        spdx.parse(json.dumps(deep).encode(), max_depth=64)


def test_duplicate_packages_collapse():
    doc = {"spdxVersion": "SPDX-2.2", "SPDXID": "SPDXRef-DOCUMENT", "packages": [
        {"SPDXID": "SPDXRef-a", "name": "lodash", "versionInfo": "4.17.21",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.21"}]},
        {"SPDXID": "SPDXRef-b", "name": "lodash", "versionInfo": "4.17.21",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.21?x=1"}]},
    ]}
    parsed = spdx.parse(json.dumps(doc).encode())
    assert len(parsed.packages) == 1 and parsed.packages[0].direct is None


def test_parse_spdx3_jsonld():
    doc = spdx.parse((FIX / "app-v3.spdx.json").read_bytes())
    assert doc.spdx_version == "SPDX-3.0.1"
    assert doc.name == "Example App 1.0" and doc.namespace == "urn:example:doc"
    assert doc.creators == ["Organization: Example Org", "Tool: make_spdx.py"]
    assert doc.created is not None and doc.created.year == 2026
    names = {p.osv_name: p for p in doc.packages}
    # the root element is the app itself, not a dependency; files are not packages
    assert set(names) == {"requests", "org.apache.logging.log4j:log4j-core", "urllib3", "mystery-lib"}
    assert names["requests"].direct is True and names["requests"].ecosystem == "PyPI"
    assert names["org.apache.logging.log4j:log4j-core"].purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert names["urllib3"].direct is False
    assert names["mystery-lib"].unresolved and doc.unresolved_count == 1
    assert "@graph" in doc.raw  # the original document is what gets stored


def test_parse_spdx3_from_sbom_tool():
    # Microsoft sbom-tool's SPDX 3.0: purls as separate ExternalIdentifier elements of
    # type "purl", SPDX 2 style relationship names, root from DESCRIBES.
    doc = spdx.parse((FIX / "sbomtool-v3.spdx.json").read_bytes())
    names = {p.osv_name: p for p in doc.packages}
    assert set(names) == {"fastapi", "starlette"}
    assert doc.unresolved_count == 0
    assert names["fastapi"].purl == "pkg:pypi/fastapi@0.167.0" and names["fastapi"].ecosystem == "PyPI"
    assert names["fastapi"].direct is True and names["starlette"].direct is False
    assert doc.creators == ["Organization: Example Org", "Tool: Microsoft.SBOMTool-4.1.5"]


@pytest.mark.parametrize(
    "graph,msg",
    [
        ({"@graph": {}}, "must be a list"),
        ({"@graph": [{"type": "CreationInfo", "specVersion": "2.3"}]}, "specVersion"),
        ({"@graph": []}, "specVersion"),
    ],
)
def test_spdx3_rejections_are_plain(graph, msg):
    with pytest.raises(spdx.SpdxError, match=msg):
        spdx.parse(json.dumps(graph).encode())
