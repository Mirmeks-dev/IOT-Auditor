"""Helpers for locating bundled package data.

``data/`` and ``templates/`` live inside the ``iot_auditor`` package and are
declared as package data in ``pyproject.toml``.  Using ``importlib.resources``
means the same code works from a source checkout and from a pipx-installed
wheel on Windows and Linux.
"""

from importlib.resources import files
from pathlib import Path

PACKAGE_NAME = "iot_auditor"


def resource_path(*parts: str) -> Path:
    """Return the filesystem path of a bundled resource."""
    return Path(str(files(PACKAGE_NAME).joinpath(*parts)))


def data_path(filename: str) -> Path:
    """Return the path of a file inside the bundled ``data/`` directory."""
    return resource_path("data", filename)


def template_path(filename: str) -> Path:
    """Return the path of a file inside the bundled ``templates/`` directory."""
    return resource_path("templates", filename)


def template_dir() -> Path:
    """Return the bundled ``templates/`` directory."""
    return resource_path("templates")
