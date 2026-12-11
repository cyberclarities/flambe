import pytest

from flambe.purl import PurlError, osv_identity, parse, to_string


def test_npm_scoped_encoded_and_raw():
    for s in ("pkg:npm/%40babel/core@7.20.0", "pkg:npm/@babel/core@7.20.0"):
        p = parse(s)
        assert (p.namespace, p.name, p.version) == ("@babel", "core", "7.20.0")
        assert osv_identity(p) == ("npm", "@babel/core")


def test_npm_scoped_without_version():
    p = parse("pkg:npm/@angular/core")
    assert p.version is None and osv_identity(p) == ("npm", "@angular/core")


def test_maven_and_pypi_and_go():
    assert osv_identity(parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")) == (
        "Maven", "org.apache.logging.log4j:log4j-core")
    p = parse("pkg:pypi/Django_REST.framework@3.0")
    assert osv_identity(p) == ("PyPI", "django-rest-framework")
    assert osv_identity(parse("pkg:golang/github.com/gorilla/mux@v1.8.0")) == ("Go", "github.com/gorilla/mux")


def test_qualifiers_and_round_trip():
    p = parse("pkg:maven/g/a@1.0?type=jar&classifier=sources#sub/path")
    assert p.qualifiers == {"type": "jar", "classifier": "sources"} and p.subpath == "sub/path"
    assert parse(to_string(p)) == p


def test_unknown_type_has_no_ecosystem():
    assert osv_identity(parse("pkg:generic/acme/thing@1"))[0] is None


@pytest.mark.parametrize("bad", ["npm/lodash", "pkg:npm", "pkg:npm/"])
def test_rejects_bad(bad):
    with pytest.raises(PurlError):
        parse(bad)
