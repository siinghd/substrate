"""Print the licence of every Go module and Rust crate linked into a release.

MIT and BSD licences require their text to travel with binaries.
"""
import json
import pathlib
import subprocess
import sys


def output(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def go_modules():
    fmt = '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}{{end}}{{end}}'
    for line in sorted(set(output("go", "list", "-deps", "-f", fmt, "./cmd/...").split("\n"))):
        if line:
            name, directory = line.split("\t")
            yield name, pathlib.Path(directory)
    yield "Go standard library", pathlib.Path(output("go", "env", "GOROOT").strip())


def rust_crates():
    meta = json.loads(output("cargo", "metadata", "--locked", "--format-version=1",
                             "--manifest-path", "guestd/Cargo.toml"))
    for pkg in sorted(meta["packages"], key=lambda p: p["name"]):
        if pkg["source"]:  # None for guestd itself
            yield f'{pkg["name"]} {pkg["version"]} ({pkg["license"]})', pathlib.Path(pkg["manifest_path"]).parent


missing = []
for name, directory in [*go_modules(), *rust_crates()]:
    texts = sorted(p for p in directory.iterdir()
                   if p.is_file() and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")))
    if not texts:
        missing.append(name)
    for path in texts:
        print(f"{'=' * 80}\n{name}: {path.name}\n{'=' * 80}\n{path.read_text(errors='replace')}\n")
if missing:
    sys.exit(f"no licence text found for: {', '.join(missing)}")
