"""Build the wheel, install it into a clean venv and import it.

Needs network access for the build backend. Run: python3 test_package.py
"""

import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        # Build from a copy so no build output lands in the source tree.
        src = tmp / "src"
        shutil.copytree(HERE, src, ignore=shutil.ignore_patterns("__pycache__", "dist"))
        subprocess.run([sys.executable, "-m", "venv", tmp / "venv"], check=True)
        python = tmp / "venv" / "bin" / "python"
        subprocess.run([python, "-m", "pip", "wheel", "-q", "--no-deps", "-w", tmp / "dist", src], check=True)
        (wheel,) = (tmp / "dist").glob("*.whl")
        names = zipfile.ZipFile(wheel).namelist()
        assert "substrate/py.typed" in names, names
        assert any(n.endswith("licenses/LICENSE") for n in names), names
        assert not any("test" in n or "fake" in n for n in names), names
        subprocess.run([python, "-m", "pip", "install", "-q", "--no-index", wheel], check=True)
        check = ("import importlib.metadata as m, substrate; "
                 "assert m.version('substrate-sdk') == substrate.__version__; "
                 "assert 'site-packages' in substrate.__file__; substrate.Substrate()")
        subprocess.run([python, "-I", "-c", check], check=True, cwd=tmp)
    print("python-package-test: PASS")


if __name__ == "__main__":
    main()
