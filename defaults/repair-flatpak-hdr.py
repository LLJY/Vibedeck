#!/usr/bin/env python3
"""Repair Moonlight's user-scoped Gamescope WSI layer for the Flatpak runtime."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent / "python"))
from lib.hdrcompat import (  # noqa: E402
    APP_ID,
    APP_REF,
    LAYER_NAME,
    OWNERSHIP_SUFFIX,
    manifest_path,
)

_VENDOR_MANIFEST = Path("files/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.x86_64.json")
_HOST_PREFIX = PurePosixPath("/var/run/host")
_PRELOAD_CHECK = "import ctypes, sys; ctypes.CDLL(sys.argv[1])"


class RepairError(RuntimeError):
    pass


def _read_manifest(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RepairError(f"Cannot read manifest {path}: {exc}") from exc
    if not isinstance(value, dict) or not isinstance(value.get("layer"), dict):
        raise RepairError(f"Manifest {path} has no layer object")
    return value


def _is_owned(value):
    layer = value.get("layer") if isinstance(value, dict) else None
    description = layer.get("description") if isinstance(layer, dict) else None
    return (isinstance(layer, dict) and layer.get("name") == LAYER_NAME
            and isinstance(description, str) and description.endswith(OWNERSHIP_SUFFIX))


def _existing_override(path, action):
    if not os.path.lexists(path):
        return None
    try:
        value = _read_manifest(path)
    except RepairError as exc:
        raise RepairError(f"Refusing to {action} unreadable override {path}: {exc}") from exc
    if not _is_owned(value):
        raise RepairError(f"Refusing to {action} foreign override {path}; expected {OWNERSHIP_SUFFIX!r}")
    return value


def _output(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").strip()
    return (value or "").strip()


def _flatpak(args, purpose, timeout):
    try:
        result = subprocess.run(args, check=False, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise RepairError("Flatpak is unavailable; install Moonlight as a Flatpak and retry") from exc
    except subprocess.TimeoutExpired as exc:
        detail = _output(exc.stderr) or _output(exc.stdout)
        suffix = f": {detail}" if detail else ""
        raise RepairError(f"{purpose} timed out after {timeout}s{suffix}") from exc
    except OSError as exc:
        raise RepairError(f"Could not run Flatpak while {purpose.lower()}: {exc}") from exc
    if result.returncode:
        detail = _output(result.stderr) or _output(result.stdout)
        suffix = f": {detail}" if detail else f" (exit {result.returncode})"
        raise RepairError(f"{purpose} failed{suffix}")
    return _output(result.stdout)


def _host_libraries(library_path, host_root):
    source = PurePosixPath(library_path) if isinstance(library_path, str) else PurePosixPath()
    try:
        relative = source.relative_to(_HOST_PREFIX)
    except ValueError:
        relative = PurePosixPath()
    if (not source.is_absolute() or ".." in source.parts or not relative.parts
            or not source.name):
        raise RepairError(f"Invalid vendor library_path {library_path!r}; expected /var/run/host/... without '..'")

    root = Path(host_root)
    candidates = [root.joinpath(*relative.parts)]
    candidates.extend(root.joinpath(*parts, source.name) for parts in (
        ("usr", "lib64"), ("usr", "lib"), ("usr", "lib", "x86_64-linux-gnu"),
    ))
    for layer in candidates:
        cpp = layer.with_name("libstdc++.so.6")
        if layer.is_file() and cpp.is_file():
            return layer, cpp
    raise RepairError("No host Gamescope WSI library and adjacent libstdc++.so.6 found in /usr/lib64, /usr/lib, or /usr/lib/x86_64-linux-gnu")


def _sandbox_path(path, host_root):
    return PurePosixPath("/var/run/host", *Path(path).relative_to(Path(host_root)).parts)


def _preflight(layer, cpp, host_root):
    layer_sandbox = _sandbox_path(layer, host_root)
    cpp_sandbox = _sandbox_path(cpp, host_root)
    _flatpak([
        "flatpak", "run", "--die-with-parent", "--branch=master", "--command=python3",
        f"--env=LD_PRELOAD={cpp_sandbox}", APP_ID, "-c", _PRELOAD_CHECK, str(layer_sandbox),
    ], "Moonlight runtime WSI ABI preflight", 30)


def _atomic_write(path, content):
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def repair(home=None, *, host_root="/"):
    """Install or update the owned override after validating it in Moonlight's runtime."""
    target = manifest_path(home)
    _existing_override(target, "replace")
    location = _flatpak(["flatpak", "info", "--show-location", APP_REF], "Locating Moonlight master", 15)
    if not location or not Path(location).is_absolute():
        raise RepairError("Flatpak returned no absolute deployment path for Moonlight master")
    vendor_path = Path(location) / _VENDOR_MANIFEST
    vendor = _read_manifest(vendor_path)
    layer = vendor["layer"]
    if layer.get("name") != LAYER_NAME:
        raise RepairError(f"Unexpected layer in vendor manifest {vendor_path}")
    host_layer, cpp = _host_libraries(layer.get("library_path"), host_root)
    description = layer.get("description")
    if not isinstance(description, str):
        raise RepairError(f"Vendor manifest {vendor_path} has no layer description")
    layer["library_path"] = str(_sandbox_path(host_layer, host_root))
    if not description.endswith(OWNERSHIP_SUFFIX):
        layer["description"] = description + OWNERSHIP_SUFFIX

    _preflight(host_layer, cpp, host_root)
    current = _existing_override(target, "replace")
    if current == vendor:
        return target
    content = json.dumps(vendor, indent=2) + "\n"
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(target, content)
    except OSError as exc:
        raise RepairError(f"Cannot write user override {target}: {exc}") from exc
    return target


def remove(home=None):
    """Remove only the user override carrying Vibedeck's ownership suffix."""
    target = manifest_path(home)
    if _existing_override(target, "remove") is None:
        return False
    try:
        target.unlink()
    except OSError as exc:
        raise RepairError(f"Cannot remove user override {target}: {exc}") from exc
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remove", action="store_true", help="remove only Vibedeck's owned user override")
    args = parser.parse_args(argv)
    try:
        if os.geteuid() == 0:
            raise RepairError("Run this command as the logged-in user, not as root or with sudo")
        if args.remove:
            removed = remove()
            print("Removed Vibedeck's Moonlight WSI override" if removed else "No owned Moonlight WSI override to remove")
        else:
            print(f"Repaired Moonlight's user-scoped WSI manifest: {repair()}")
    except RepairError as exc:
        print(f"{Path(sys.argv[0]).name}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
