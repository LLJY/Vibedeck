#!/usr/bin/env python3
"""Install the root-owned, socket-activated Wi-Fi scan guardian."""

import argparse
import grp
import os
import pwd
import re
import subprocess
import sys
import tempfile
import stat
from pathlib import Path

HELPER_PATH = Path("/usr/local/libexec/vibedeck-wifi-scan.py")
UNIT_DIR = Path("/etc/systemd/system")
SERVICE_NAME = "vibedeck-wifi-scan.service"
SOCKET_NAME = "vibedeck-wifi-scan.socket"
STATE_PATH = Path("/run/vibedeck-wifi-scan/state.json")
_ACCOUNT_RE = re.compile(r"^[a-z_][a-z0-9_-]*\$?$")


def configured_account(user):
    if not isinstance(user, str) or not _ACCOUNT_RE.fullmatch(user):
        raise ValueError("The configured stream user name is invalid")
    try:
        account = pwd.getpwnam(user)
        group = grp.getgrgid(account.pw_gid)
    except KeyError as exc:
        raise ValueError(f"Configured stream user {user!r} does not exist") from exc
    if account.pw_uid == 0:
        raise ValueError("The stream user must be a non-root account")
    return account, group


def render_units(user, group):
    service = f"""[Unit]
Description=Vibedeck stream-scoped Wi-Fi scan guardian

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I {HELPER_PATH} --user {user}
ExecStopPost=/usr/bin/python3 -I {HELPER_PATH} --user {user} --restore
RuntimeDirectory=vibedeck-wifi-scan
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
KillMode=control-group
TimeoutStopSec=15s
"""
    socket = f"""[Unit]
Description=Vibedeck Wi-Fi scan guardian socket

[Socket]
Accept=no
ListenStream=/run/vibedeck-wifi-scan.sock
SocketUser={user}
SocketGroup={group}
SocketMode=0600
RemoveOnStop=yes
Service={SERVICE_NAME}

[Install]
WantedBy=sockets.target
"""
    return service.encode("utf-8"), socket.encode("utf-8")


def install_root_file(destination, content, mode):
    destination = Path(destination)
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{destination.name}-", dir=destination.parent)
    try:
        os.fchmod(fd, mode)
        os.fchown(fd, 0, 0)
        with os.fdopen(fd, "wb", closefd=True) as output:
            fd = -1
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
        temporary = None
        directory_fd = os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def install_files(user, root="/", source_dir=None):
    account, group = configured_account(user)
    source_dir = Path(source_dir) if source_dir is not None else Path(__file__).resolve().parent
    source = source_dir / "python" / "lib" / "wifiscanguardian.py"
    try:
        fd = os.open(source, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as helper_file:
            if not stat.S_ISREG(os.fstat(helper_file.fileno()).st_mode):
                raise ValueError("The guardian source must be a regular, non-symlink file")
            helper = helper_file.read()
    except OSError as exc:
        raise ValueError("Could not read the standalone Wi-Fi scan guardian source") from exc
    if not helper:
        raise ValueError("The standalone Wi-Fi scan guardian source is empty")

    root = Path(root)
    service, socket_unit = render_units(account.pw_name, group.gr_name)
    install_root_file(root / HELPER_PATH.relative_to("/"), helper, 0o755)
    install_root_file(root / UNIT_DIR.relative_to("/") / SERVICE_NAME, service, 0o644)
    install_root_file(root / UNIT_DIR.relative_to("/") / SOCKET_NAME, socket_unit, 0o644)


def _systemctl(*arguments):
    environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    subprocess.run(["/usr/bin/systemctl", *arguments], check=True, env=environment)


def stop_existing_install(user):
    socket_unit = UNIT_DIR / SOCKET_NAME
    service_unit = UNIT_DIR / SERVICE_NAME
    if socket_unit.exists() or service_unit.exists():
        print(
            "Updating the Wi-Fi scan guardian stops active guarded streams before replacing its root helper.",
            file=sys.stderr,
        )
        if socket_unit.exists():
            _systemctl("stop", SOCKET_NAME)
        if service_unit.exists():
            _systemctl("stop", SERVICE_NAME)

    if os.path.lexists(STATE_PATH):
        try:
            helper_info = os.lstat(HELPER_PATH)
        except OSError as exc:
            raise ValueError(
                "A Wi-Fi scan recovery journal remains but the previous root helper is unavailable"
            ) from exc
        if (not stat.S_ISREG(helper_info.st_mode) or helper_info.st_uid != 0
                or stat.S_IMODE(helper_info.st_mode) & 0o022):
            raise ValueError("The previous guardian helper is not safe to use for recovery")
        environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        subprocess.run(
            ["/usr/bin/python3", "-I", str(HELPER_PATH), "--user", user, "--restore"],
            check=True, env=environment,
        )
        if os.path.lexists(STATE_PATH):
            raise ValueError(
                "The Wi-Fi scan recovery journal is still unresolved; the old helper was retained"
            )


def install(user):
    if os.geteuid() != 0:
        raise PermissionError("Run this installer with sudo so the guardian and units are root-owned")
    configured_account(user)
    stop_existing_install(user)
    install_files(user)
    _systemctl("daemon-reload")
    _systemctl("enable", "--now", SOCKET_NAME)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user", required=True, help="non-root account that owns the socket")
    args = parser.parse_args(argv)
    try:
        install(args.user)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"install-wifi-scan: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
