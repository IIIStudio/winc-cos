#!/usr/bin/env python3
"""Build deterministic prebuilt archives for the cos-upload plugin.

The plugin is pure Python, so every supported system/architecture receives the
same runtime sources packed with fixed ZIP metadata.  The same script is used
by GitHub Actions and locally, keeping the SHA-256 and size recorded in
plugin.json reproducible.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

TARGETS = (
    "macos-arm64",
    "macos-x64",
    "linux-arm64",
    "linux-x64",
    "windows-arm64",
    "windows-x64",
)
DEFAULT_REPOSITORY = "IIIStudio/winc-cos"
_ZIP_DATE_TIME = (1980, 1, 1, 0, 0, 0)
_ZIP_MODE = 0o100644


def collect_source_files(plugin_dir: Path):
    files = {}
    main_py = plugin_dir / "main.py"
    if not main_py.is_file():
        raise FileNotFoundError(f"Missing plugin entry point: {main_py}")
    files["main.py"] = main_py.read_bytes()
    package_dir = plugin_dir / "winc_cos_upload"
    if not package_dir.is_dir():
        raise FileNotFoundError(f"Missing plugin package: {package_dir}")
    for path in sorted(package_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        relative = path.relative_to(plugin_dir).as_posix()
        files[relative] = path.read_bytes()
    return sorted(files.items())


def build_archive(files) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in files:
            info = zipfile.ZipInfo(name, _ZIP_DATE_TIME)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = _ZIP_MODE << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def build_archives(plugin_dir: Path, output_dir: Path):
    files = collect_source_files(plugin_dir)
    archive_bytes = build_archive(files)
    digest = hashlib.sha256(archive_bytes).hexdigest()
    output_dir.mkdir(parents=True, exist_ok=True)
    result = {}
    for target in TARGETS:
        asset_name = f"cos-upload-{target}.zip"
        (output_dir / asset_name).write_bytes(archive_bytes)
        result[target] = {
            "asset": asset_name,
            "sha256": digest,
            "size": len(archive_bytes),
        }
    return result


def expected_entry(repository: str, version: str, info: dict):
    asset_url = (
        f"https://github.com/{repository}/releases/download/"
        f"v{version}/{info['asset']}"
    )
    return {
        "url": asset_url,
        "sha256": info["sha256"],
        "size": info["size"],
    }


def read_manifest(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_manifest(path: Path, manifest):
    path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def update_manifest(path: Path, built, repository: str):
    manifest = read_manifest(path)
    version = str(manifest["version"])
    binaries = {}
    for target in TARGETS:
        binaries[target] = expected_entry(repository, version, built[target])
    main = manifest.setdefault("main", {})
    main["binaries"] = binaries
    write_manifest(path, manifest)


def verify_manifest(path: Path, built, repository: str):
    manifest = read_manifest(path)
    errors = []
    version = str(manifest.get("version"))
    binaries = manifest.get("main", {}).get("binaries")
    if not isinstance(binaries, dict):
        errors.append("main.binaries is missing")
    else:
        for target in TARGETS:
            expected = expected_entry(repository, version, built[target])
            actual = binaries.get(target)
            if actual != expected:
                errors.append(
                    f"{target}: manifest {actual!r} does not match built {expected!r}"
                )
        unexpected = sorted(set(binaries) - set(TARGETS))
        if unexpected:
            errors.append("Unexpected binaries entries: " + ", ".join(unexpected))
    if errors:
        for message in errors:
            print(message, file=sys.stderr)
        return False
    print(f"Manifest binaries verified for version {version}.")
    return True


def stage_local(plugin_dir: Path, destination: Path):
    destination.mkdir(parents=True, exist_ok=True)
    for name, data in collect_source_files(plugin_dir):
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print(f"Staged runtime files into {destination}.")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--plugin-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "plugins" / "cos-upload",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("dist/binaries"),
        help="Directory for the built ZIP archives.",
    )
    parser.add_argument(
        "--repository",
        default=DEFAULT_REPOSITORY,
        help="GitHub repository that publishes the release assets.",
    )
    parser.add_argument(
        "--write-manifest",
        type=Path,
        help="Update main.binaries in plugin.json with the built archives.",
    )
    parser.add_argument(
        "--verify-manifest",
        type=Path,
        help="Fail when main.binaries does not match the built archives.",
    )
    parser.add_argument(
        "--stage-local",
        nargs="?",
        const="",
        help="Also copy the runtime files into .winc-bin for local development.",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    built = build_archives(args.plugin_dir, args.output)
    for target in TARGETS:
        info = built[target]
        print(f"{info['asset']}  {info['size']} bytes  sha256={info['sha256']}")
    if args.write_manifest:
        update_manifest(args.write_manifest, built, args.repository)
        print(f"Updated {args.write_manifest}.")
    if args.stage_local is not None:
        destination = (
            Path(args.stage_local)
            if args.stage_local
            else args.plugin_dir / ".winc-bin"
        )
        stage_local(args.plugin_dir, destination)
    if args.verify_manifest:
        if not verify_manifest(args.verify_manifest, built, args.repository):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
