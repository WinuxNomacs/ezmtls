import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "gen_reference.py"

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 14), reason="the generator shows annotations with annotationlib (3.14+)"
)


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_reference", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_cli_and_api_reference_pages_match_the_code():
    generator = _generator()
    stale = [
        path.name
        for path, text in generator.pages().items()
        if not path.exists() or path.read_text(encoding="utf-8") != text
    ]
    assert not stale, f"run: uv run python scripts/gen_reference.py (stale: {stale})"


def test_every_public_name_of_the_documented_modules_has_a_heading():
    generator = _generator()
    api = generator.api_page()
    for module_name in generator.API_MODULES:
        module = importlib.import_module(module_name)
        for name in module.__all__:
            assert f"### `{name}`" in api, f"{module_name}.{name} is missing"
