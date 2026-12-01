#!/usr/bin/env python3
"""Build portable macOS archives and a Homebrew formula for the same artifacts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}


def run(*command, **kwargs):
    return subprocess.check_output(command, cwd=ROOT, text=True, **kwargs).strip()


def ruby_string(value):
    # Single-quoted Ruby strings do not interpolate user-provided URLs.
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", action="append", choices=TARGETS,
                        help="repeat for both architectures; requires the Rust targets and macOS SDK")
    parser.add_argument("--universal", action="store_true", help="build both architectures and merge with lipo")
    parser.add_argument("--base-url", help="public HTTPS directory that will contain the archives")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    if platform.system() != "Darwin":
        parser.error("build on macOS with the Xcode command line tools installed")
    if args.base_url:
        url = urlsplit(args.base_url)
        if url.scheme != "https" or not url.netloc or url.query or url.fragment or any(c in args.base_url for c in "\r\n\0"):
            parser.error("--base-url must be an HTTPS directory URL without query or fragment")
    targets = list(TARGETS) if args.universal else list(dict.fromkeys(args.target or [
        "aarch64-apple-darwin" if platform.machine() == "arm64" else "x86_64-apple-darwin"
    ]))
    metadata = json.loads(run("cargo", "metadata", "--offline", "--no-deps", "--format-version", "1"))
    package = next(p for p in metadata["packages"] if p["name"] == "vxlan-feth")
    version = package["version"]
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    target_dir = Path(metadata["target_directory"])
    build_info = {
        "version": version,
        "source_revision": run("git", "rev-parse", "HEAD"),
        "source_dirty": bool(run("git", "status", "--porcelain")),
        "minimum_macos": "13.0",
        "rustc": run("rustc", "--version"),
    }
    env = os.environ.copy()
    env["MACOSX_DEPLOYMENT_TARGET"] = "13.0"
    for target in targets:
        command = ["cargo", "build", "--locked", "--release", "--target", target]
        if args.offline:
            command.append("--offline")
        subprocess.run(command, cwd=ROOT, env=env, check=True)

    artifacts = []
    with tempfile.TemporaryDirectory(prefix="vxlan-feth-package-") as temporary:
        stage = Path(temporary)
        binaries = [(TARGETS[target], target_dir / target / "release/vxlan-feth") for target in targets]
        if args.universal:
            universal = stage / "vxlan-feth-universal"
            subprocess.run(["lipo", "-create", *[str(binary) for _, binary in binaries], "-output", str(universal)], check=True)
            binaries = [("universal", universal)]
        for architecture, binary in binaries:
            bundle_name = f"vxlan-feth-{version}-macos-{architecture}"
            bundle = stage / bundle_name
            (bundle / "bin").mkdir(parents=True)
            executable = bundle / "bin/vxlan-feth"
            shutil.copy2(binary, executable)
            # Sign after lipo/copy, before checksums. This also covers Intel binaries.
            subprocess.run(["codesign", "--force", "--sign", "-", str(executable)], check=True)
            for filename in ["README.md", "LICENSE", "vxlan-feth-example.yaml", "vxlan-feth-multi-example.yaml"]:
                shutil.copy2(ROOT / filename, bundle / filename)
            (bundle / "build-info.json").write_text(json.dumps({**build_info, "architecture": architecture}, indent=2) + "\n")
            archive = output / (bundle_name + ".tar.gz")
            with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tar:
                tar.add(bundle, arcname=bundle_name)
            artifacts.append({"architecture": architecture, "filename": archive.name,
                              "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()})

    (output / "SHA256SUMS").write_text("".join(f"{a['sha256']}  {a['filename']}\n" for a in artifacts))
    (output / "release.json").write_text(json.dumps({**build_info, "artifacts": artifacts}, indent=2) + "\n")
    blocks = []
    for artifact in artifacts:
        url = args.base_url.rstrip("/") + "/" + artifact["filename"] if args.base_url else (output / artifact["filename"]).as_uri()
        lines = f"    url {ruby_string(url)}\n    sha256 {ruby_string(artifact['sha256'])}"
        arch = artifact["architecture"]
        if arch == "universal":
            blocks.append(lines.replace("    ", "  ", 1).replace("\n    ", "\n  "))
        else:
            blocks.append(f"  on_{'arm' if arch == 'arm64' else 'intel'} do\n{lines}\n  end")
    if len(artifacts) == 1 and artifacts[0]["architecture"] != "universal":
        blocks.append(f"  depends_on arch: :{artifacts[0]['architecture']}")
    formula = (ROOT / "homebrew/vxlan-feth.rb.in").read_text()
    formula = formula.replace("@@VERSION@@", ruby_string(version)).replace("@@ARTIFACTS@@", "\n\n".join(blocks))
    (output / "vxlan-feth.rb").write_text(formula)
    print(f"Artifacts and Homebrew formula: {output}")
    if not args.base_url:
        print("Formula uses local file URLs. Use --base-url for a distributable tap formula.")


if __name__ == "__main__":
    main()
