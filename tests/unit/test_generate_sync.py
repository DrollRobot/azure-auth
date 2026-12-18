"""Unit tests for scripts/generate_sync.py's rewrite of one module.

The script is loaded from its file, since scripts/ is not a package.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "generate_sync.py"

pytestmark = pytest.mark.unit

# A docstring with column-0 lines that read like imports.
DOCSTRING = '''"""A module whose docstring has lines like imports.

from the original, this module is rewritten.
import nothing from here.
"""
'''


def _load_script() -> ModuleType:
    """Load scripts/generate_sync.py as a module.

    Returns:
        The loaded module.
    """
    spec = importlib.util.spec_from_file_location("generate_sync", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Its dataclasses look their module up in sys.modules while the module runs.
    sys.modules.setdefault(spec.name, module)
    spec.loader.exec_module(module)
    return module


generator = _load_script()


def top_level_imports(source: str) -> list[str]:
    """List the module-level import statements of a module, in order.

    Args:
        source: The module's source code.

    Returns:
        Each import statement as source text.
    """
    tree = ast.parse(source)
    return [
        ast.unparse(node) for node in tree.body if isinstance(node, ast.Import | ast.ImportFrom)
    ]


def test_threading_is_imported_after_the_future_import_and_not_in_the_docstring() -> None:
    """The lock's import goes after ``from __future__``; the docstring stays as it was."""
    source = (
        DOCSTRING + "\nfrom __future__ import annotations\n\nimport asyncio\n\n"
        "LOCK = asyncio.Lock()\n"
    )

    rewritten = generator.transform("module.py", source)

    assert ast.get_docstring(ast.parse(rewritten)) == ast.get_docstring(ast.parse(source))
    assert top_level_imports(rewritten) == [
        "from __future__ import annotations",
        "import threading",
        "import time",
    ]
    assert "LOCK = threading.Lock()" in rewritten


def test_threading_is_imported_before_the_first_import_without_a_future_import() -> None:
    """Without ``from __future__``, the lock's import goes before the first import."""
    source = DOCSTRING + "\nfrom collections import abc\nimport asyncio\n\nLOCK = asyncio.Lock()\n"

    rewritten = generator.transform("module.py", source)

    assert ast.get_docstring(ast.parse(rewritten)) == ast.get_docstring(ast.parse(source))
    assert top_level_imports(rewritten) == [
        "import threading",
        "from collections import abc",
        "import time",
    ]


def test_a_module_that_imports_threading_already_gets_no_second_import() -> None:
    """A module that imports ``threading`` itself keeps its one import."""
    source = "import asyncio\nimport threading\n\nLOCK = asyncio.Lock()\n"

    rewritten = generator.transform("module.py", source)

    assert top_level_imports(rewritten) == ["import time", "import threading"]
