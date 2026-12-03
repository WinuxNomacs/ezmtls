"""Runs docs/oneshot.py as a user would, but with the CA service image built from local wheels
(the version being tested may not be on PyPI yet).

Usage: python oneshot_driver.py WHEEL_FOLDER [oneshot.py options]
"""

import importlib.util
import shutil
import sys
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).parent.parent / "docs" / "oneshot.py"


def main() -> None:
    wheels = [next(Path(sys.argv[1]).glob(f"{name}-*.whl")) for name in ("ezmtls", "ezcerts")]
    spec = importlib.util.spec_from_file_location("oneshot", SCRIPT)
    assert spec is not None and spec.loader is not None
    oneshot: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(oneshot)
    write_deployment = oneshot.write_deployment

    def with_wheels(ca: Any, deployment: Any, out: Path, **options: Any) -> None:
        deployment.wheels = tuple(w.name for w in wheels)
        write_deployment(ca, deployment, out, **options)
        for wheel in wheels:
            shutil.copyfile(wheel, out / "compose" / "ca-service" / wheel.name)

    oneshot.write_deployment = with_wheels
    sys.argv = ["oneshot.py", *sys.argv[2:]]
    oneshot.main()


if __name__ == "__main__":
    main()
