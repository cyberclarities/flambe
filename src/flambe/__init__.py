"""Flambe: SBOM patch-gap tool."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("flambe")  # from VERSION, via pyproject.toml
except PackageNotFoundError:  # running from a source tree that isn't installed
    __version__ = "0+unknown"
