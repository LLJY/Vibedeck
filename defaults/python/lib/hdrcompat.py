import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path, PurePosixPath


APP_ID = "com.moonlight_stream.Moonlight"
APP_REF = APP_ID + "//master"
LAYER_NAME = "VK_LAYER_FROG_gamescope_wsi_x86_64"
OVERRIDE_NAME = "vibedeck-gamescope-wsi.x86_64.json"
OWNERSHIP_SUFFIX = " [Vibedeck repair]"


def manifest_path(home: str | os.PathLike[str] | None = None) -> Path:
    root = Path.home() if home is None else Path(home)
    return (root / ".var" / "app" / APP_ID / "config" / "vulkan" /
            "implicit_layer.d" / OVERRIDE_NAME)


def flatpak_hdr_options(env: Mapping[str, str] | None = None,
                        home: str | os.PathLike[str] | None = None) -> list[str]:
    override = manifest_path(home)
    try:
        mode = override.lstat().st_mode
    except FileNotFoundError:
        return []
    except OSError as error:
        raise RuntimeError(
            f"Cannot inspect Moonlight HDR repair manifest {override}; "
            "rerun repair-flatpak-hdr.py to reinstall it.") from error

    if not stat.S_ISREG(mode):
        raise RuntimeError(
            f"Moonlight HDR repair manifest {override} is not a regular owned file; "
            "move it aside before reinstalling with repair-flatpak-hdr.py.")

    try:
        with override.open(encoding="utf-8") as file:
            document = json.load(file)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"Moonlight HDR repair manifest {override} is unreadable or malformed; "
            "move this file aside and rerun repair-flatpak-hdr.py.") from error

    layer = document.get("layer") if isinstance(document, dict) else None
    if not isinstance(layer, dict):
        raise RuntimeError(
            f"Moonlight HDR repair manifest {override} is malformed; "
            "move this file aside and rerun repair-flatpak-hdr.py.")
    enable_environment = layer.get("enable_environment")
    implementation_version = layer.get("implementation_version")
    if isinstance(implementation_version, str) and implementation_version.isdecimal():
        implementation_version = int(implementation_version)
    if (
            not isinstance(document.get("file_format_version"), str)
            or not document["file_format_version"]
            or layer.get("type") not in {"GLOBAL", "INSTANCE", "DEVICE"}
            or not isinstance(layer.get("api_version"), str)
            or not layer["api_version"]
            or not isinstance(implementation_version, int)
            or isinstance(implementation_version, bool)
            or implementation_version < 0
            or not isinstance(enable_environment, dict)
            or enable_environment.get("ENABLE_GAMESCOPE_WSI") != "1"
            or ("functions" in layer and not isinstance(layer["functions"], dict))
            or ("disable_environment" in layer and
                not isinstance(layer["disable_environment"], dict))
    ):
        raise RuntimeError(
            f"Moonlight HDR repair manifest {override} is malformed or no longer "
            "configures the Gamescope layer; rerun repair-flatpak-hdr.py.")
    description = layer.get("description")
    if (layer.get("name") != LAYER_NAME or not isinstance(description, str) or
            not description.endswith(OWNERSHIP_SUFFIX)):
        raise RuntimeError(
            f"Moonlight HDR override {override} is not owned by Vibedeck; "
            "move it aside before using the built-in Flatpak client.")

    library_path = layer.get("library_path")
    if not isinstance(library_path, str) or "\0" in library_path:
        raise RuntimeError(
            f"Moonlight HDR repair manifest {override} has an invalid library_path; "
            "rerun repair-flatpak-hdr.py to reinstall it.")
    sandbox_library = PurePosixPath(library_path)
    prefix = "/var/run/host/"
    if (not sandbox_library.is_absolute() or not library_path.startswith(prefix) or
            ".." in sandbox_library.parts or str(sandbox_library) != library_path):
        raise RuntimeError(
            f"Moonlight HDR repair manifest {override} has an invalid library_path "
            f"{library_path!r}; expected an absolute /var/run/host path without '..'. "
            "Rerun repair-flatpak-hdr.py to reinstall it.")

    host_library = Path("/" + library_path[len(prefix):])
    host_cpp = host_library.with_name("libstdc++.so.6")
    missing = [str(path) for path in (host_library, host_cpp) if not path.is_file()]
    if missing:
        raise RuntimeError(
            "Moonlight HDR repair is incomplete; missing host file(s): " +
            ", ".join(missing) +
            ". Rerun repair-flatpak-hdr.py to reinstall it.")

    sandbox_cpp = str(sandbox_library.with_name("libstdc++.so.6"))
    launch_env = os.environ if env is None else env
    preload = launch_env.get("LD_PRELOAD")
    if preload:
        sandbox_cpp += ":" + preload
    return ["--env=ENABLE_GAMESCOPE_WSI=1", f"--env=LD_PRELOAD={sandbox_cpp}"]
