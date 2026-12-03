#!/usr/bin/env python3
"""Root-owned supervisor for stream-scoped wpa_supplicant bgscan leases."""

import argparse
import asyncio
import json
import hashlib
import math
import os
import pwd
import re
import signal
import socket
import stat
import struct
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

SOCKET_PATH = "/run/vibedeck-wifi-scan.sock"
STATE_DIR = "/run/vibedeck-wifi-scan"
STATE_PATH = f"{STATE_DIR}/state.json"
BUS_NAME = "fi.w1.wpa_supplicant1"
ROOT_PATH = "/fi/w1/wpa_supplicant1"
ROOT_INTERFACE = "fi.w1.wpa_supplicant1"
INTERFACE_INTERFACE = "fi.w1.wpa_supplicant1.Interface"
NETWORK_INTERFACE = "fi.w1.wpa_supplicant1.Network"
DBUS_INTERFACE = "org.freedesktop.DBus"
DBUS_PATH = "/org/freedesktop/DBus"
DBUS_SERVICE = "org.freedesktop.DBus"
MAX_REQUEST_BYTES = 64 * 1024
MAX_OUTPUT_LINE = 1024 * 1024
REQUEST_TIMEOUT = 10.0
BUS_TIMEOUT = 5.0
OUTPUT_DRAIN_TIMEOUT = 10.0
OUTPUT_EOF_GRACE = 2.0
TERMINAL_GRACE = 5.0
CHILD_TERM_GRACE = 2.0
CHILD_KILL_GRACE = 2.0
COVERAGE_INTERVAL = 2.0
MAX_STARTUP_TIMEOUT = 3600.0

_OWNER_RE = re.compile(r"^:[0-9]+\.[0-9]+$")
_OBJECT_COMPONENT_RE = re.compile(r"^[A-Za-z0-9_]+$")
_ACCOUNT_RE = re.compile(r"^[a-z_][a-z0-9_-]*\$?$")
_NETWORK_IDENTITY_FIELDS = ("ssid", "bssid", "key_mgmt", "proto", "mode", "scan_ssid")


class GuardianError(RuntimeError):
    """An actionable failure that must not fall back to an unguarded launch."""


class ProtocolError(GuardianError):
    pass

class NoSupplicantOwner(GuardianError):
    pass


@dataclass(frozen=True)
class UserAccount:
    name: str
    uid: int
    gid: int
    home: str
    groups: tuple


def account_for_name(name):
    if not isinstance(name, str) or not _ACCOUNT_RE.fullmatch(name):
        raise GuardianError("The configured stream user name is invalid")
    try:
        entry = pwd.getpwnam(name)
    except KeyError as exc:
        raise GuardianError(f"Configured stream user {name!r} does not exist") from exc
    if entry.pw_uid == 0:
        raise GuardianError("The stream user must be a non-root account")
    try:
        groups = tuple(sorted(set(os.getgrouplist(entry.pw_name, entry.pw_gid))))
    except OSError as exc:
        raise GuardianError("Could not read the configured user's supplementary groups") from exc
    return UserAccount(entry.pw_name, entry.pw_uid, entry.pw_gid, entry.pw_dir, groups)


def valid_object_path(value):
    if not isinstance(value, str) or not value.startswith("/"):
        return False
    if value == "/":
        return True
    return all(_OBJECT_COMPONENT_RE.fullmatch(part) for part in value[1:].split("/"))


class UnsafeBgscanValue(GuardianError):
    pass


def _validate_bgscan_text(value):
    if not isinstance(value, str) or len(value) > 4096:
        raise UnsafeBgscanValue("The supplicant bgscan value is not a supported string")
    if any(ord(char) < 0x20 or ord(char) > 0x7e or char in {'"', "\\"} for char in value):
        raise UnsafeBgscanValue("The supplicant bgscan value cannot be restored exactly")
    return value


def decode_bgscan_value(value):
    """Decode the config-quoted form returned by wpa_supplicant, without guessing."""
    if not isinstance(value, str):
        raise UnsafeBgscanValue("The supplicant bgscan property is not a string")
    if not (value.startswith('"') or value.endswith('"')):
        return _validate_bgscan_text(value)
    if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        raise UnsafeBgscanValue("The supplicant bgscan property has invalid quoting")

    decoded = []
    index = 1
    end = len(value) - 1
    escapes = {"\\": "\\", '"': '"', "n": "\n", "r": "\r", "t": "\t", "e": "\x1b"}
    while index < end:
        char = value[index]
        if char == '"':
            raise UnsafeBgscanValue("The supplicant bgscan property has invalid quoting")
        if char != "\\":
            decoded.append(char)
            index += 1
            continue
        index += 1
        if index >= end:
            raise UnsafeBgscanValue("The supplicant bgscan property has an incomplete escape")
        escaped = value[index]
        if escaped == "x":
            digits = value[index + 1:index + 3]
            if len(digits) != 2 or not re.fullmatch(r"[0-9a-fA-F]{2}", digits):
                raise UnsafeBgscanValue("The supplicant bgscan property has an unsupported escape")
            decoded.append(chr(int(digits, 16)))
            index += 3
        elif escaped in "01234567":
            digits = escaped
            index += 1
            while index < end and len(digits) < 3 and value[index] in "01234567":
                digits += value[index]
                index += 1
            decoded.append(chr(int(digits, 8)))
        elif escaped in escapes:
            decoded.append(escapes[escaped])
            index += 1
        else:
            raise UnsafeBgscanValue("The supplicant bgscan property has an unsupported escape")
    return _validate_bgscan_text("".join(decoded))

def validate_launch_request(value):
    if not isinstance(value, dict):
        raise ProtocolError("The request must be a JSON object")
    if set(value) == {"cancel_all"} and value["cancel_all"] is True:
        return {"cancel_all": True}
    if set(value) != {"argv", "env", "startup_timeout"}:
        raise ProtocolError("Expected a launch request or cancel_all request")

    argv = value["argv"]
    env = value["env"]
    timeout = value["startup_timeout"]
    if not isinstance(argv, list) or not argv or len(argv) > 256:
        raise ProtocolError("The launch argv must be a non-empty bounded string list")
    if any(not isinstance(arg, str) or "\0" in arg for arg in argv):
        raise ProtocolError("Every launch argument must be a string without NUL bytes")
    if not os.path.isabs(argv[0]):
        raise ProtocolError("The stream executable must be an absolute path")
    try:
        argv_size = sum(len(arg.encode("utf-8")) for arg in argv)
    except UnicodeEncodeError as exc:
        raise ProtocolError("The launch argv contains invalid Unicode") from exc
    if argv_size > MAX_REQUEST_BYTES // 2:
        raise ProtocolError("The launch argv is too large")
    if not isinstance(env, dict) or len(env) > 1024:
        raise ProtocolError("The launch environment must be a bounded string map")
    for key, item in env.items():
        if (not isinstance(key, str) or not key or "=" in key or "\0" in key
                or not isinstance(item, str) or "\0" in item):
            raise ProtocolError("The launch environment contains an invalid entry")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ProtocolError("The startup timeout must be a positive finite number")
    if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_STARTUP_TIMEOUT:
        raise ProtocolError("The startup timeout must be between 0 and 3600 seconds")
    return {"argv": tuple(argv), "env": dict(env), "startup_timeout": float(timeout)}


def _decode_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


async def read_json_line(reader, timeout=None):
    try:
        operation = reader.readuntil(b"\n")
        line = await asyncio.wait_for(operation, timeout) if timeout is not None else await operation
    except asyncio.LimitOverrunError as exc:
        raise ProtocolError("The IPC request exceeds the maximum size") from exc
    except asyncio.TimeoutError as exc:
        raise ProtocolError("The IPC request timed out") from exc
    except asyncio.IncompleteReadError as exc:
        if exc.partial:
            raise ProtocolError("The IPC request ended before its newline") from exc
        raise ProtocolError("The IPC peer closed before sending a request") from exc
    if len(line) > MAX_REQUEST_BYTES:
        raise ProtocolError("The IPC request exceeds the maximum size")
    try:
        return json.loads(line.decode("utf-8"), object_pairs_hook=_decode_json_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ProtocolError("The IPC request is not valid UTF-8 JSON") from exc


async def write_json_line(writer, value, timeout=OUTPUT_DRAIN_TIMEOUT):
    payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    writer.write(payload)
    await asyncio.wait_for(writer.drain(), timeout)


class StateStore:
    """Atomic, private runtime journal; entries contain only owned bgscan values."""

    def __init__(self, path=STATE_PATH, owner_uid=None, owner_gid=None):
        self.path = Path(path)
        self.owner_uid = os.geteuid() if owner_uid is None else owner_uid
        self.owner_gid = os.getegid() if owner_gid is None else owner_gid

    def _ensure_directory(self):
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = os.lstat(self.path.parent)
        except OSError as exc:
            raise GuardianError("Could not create the private Wi-Fi scan state directory") from exc
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner_uid:
            raise GuardianError("The Wi-Fi scan state directory is not safely owned")
        if stat.S_IMODE(info.st_mode) != 0o700:
            try:
                os.chmod(self.path.parent, 0o700, follow_symlinks=False)
            except OSError as exc:
                raise GuardianError("Could not secure the Wi-Fi scan state directory") from exc

    def _validate_file(self, info):
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner_uid
                or info.st_nlink != 1):
            raise GuardianError("The Wi-Fi scan recovery journal is not a private regular file")
        if stat.S_IMODE(info.st_mode) != 0o600:
            try:
                os.chmod(self.path, 0o600, follow_symlinks=False)
            except OSError as exc:
                raise GuardianError("Could not secure the Wi-Fi scan recovery journal") from exc

    def _validate_entries(self, entries):
        if not isinstance(entries, list) or len(entries) > 256:
            raise GuardianError("The Wi-Fi scan recovery journal is malformed")
        base_fields = {"owner", "interface", "network", "original"}
        journal_fields = base_fields | {"fingerprint", "generation", "invalidated"}
        validated = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise GuardianError("The Wi-Fi scan recovery journal is malformed")
            fields = set(entry)
            legacy = fields == base_fields
            if not legacy and fields != journal_fields:
                raise GuardianError("The Wi-Fi scan recovery journal is malformed")
            if (not isinstance(entry["owner"], str) or not _OWNER_RE.fullmatch(entry["owner"])
                    or not valid_object_path(entry["interface"])
                    or not valid_object_path(entry["network"])):
                raise GuardianError("The Wi-Fi scan recovery journal is malformed")
            try:
                original = _validate_bgscan_text(entry["original"])
            except GuardianError as exc:
                raise GuardianError("The Wi-Fi scan recovery journal has an invalid value") from exc
            if not original:
                raise GuardianError("The Wi-Fi scan recovery journal has an empty original value")
            fingerprint = None if legacy else entry["fingerprint"]
            generation = 0 if legacy else entry["generation"]
            invalidated = True if legacy else entry["invalidated"]
            if (fingerprint is not None and (not isinstance(fingerprint, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", fingerprint))):
                raise GuardianError("The Wi-Fi scan recovery journal has an invalid network identity")
            if (not isinstance(generation, int) or isinstance(generation, bool) or generation < 0
                    or not isinstance(invalidated, bool)):
                raise GuardianError("The Wi-Fi scan recovery journal has invalid network state")
            validated.append({
                "owner": entry["owner"], "interface": entry["interface"],
                "network": entry["network"], "original": original,
                "fingerprint": fingerprint, "generation": generation,
                "invalidated": invalidated,
            })
        return validated

    def read(self):
        self._ensure_directory()
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise GuardianError("Could not inspect the Wi-Fi scan recovery journal") from exc
        self._validate_file(info)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.path, flags)
            with os.fdopen(fd, "r", encoding="utf-8") as state_file:
                data = state_file.read(1024 * 1024 + 1)
        except (OSError, UnicodeError) as exc:
            raise GuardianError("Could not read the Wi-Fi scan recovery journal") from exc
        if len(data) > 1024 * 1024:
            raise GuardianError("The Wi-Fi scan recovery journal is too large")
        try:
            value = json.loads(data, object_pairs_hook=_decode_json_pairs)
        except (json.JSONDecodeError, ValueError) as exc:
            raise GuardianError("The Wi-Fi scan recovery journal is malformed") from exc
        if (not isinstance(value, dict) or set(value) != {"version", "entries"}
                or not isinstance(value["version"], int) or isinstance(value["version"], bool)
                or value["version"] not in (1, 2)):
            raise GuardianError("The Wi-Fi scan recovery journal has an unsupported format")
        if value["version"] == 1:
            if not isinstance(value["entries"], list) or any(
                    not isinstance(entry, dict)
                    or set(entry) != {"owner", "interface", "network", "original"}
                    for entry in value["entries"]):
                raise GuardianError("The Wi-Fi scan recovery journal is malformed")
        return self._validate_entries(value["entries"])

    def write(self, entries):
        entries = self._validate_entries(entries)
        self._ensure_directory()
        try:
            existing = os.lstat(self.path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise GuardianError("Could not inspect the Wi-Fi scan recovery journal") from exc
        if existing is not None:
            self._validate_file(existing)
        content = json.dumps({"version": 2, "entries": entries},
                             separators=(",", ":"), ensure_ascii=True).encode("ascii")
        temporary = None
        fd = None
        try:
            fd, temporary = tempfile.mkstemp(prefix=".state-", dir=self.path.parent)
            os.fchmod(fd, 0o600)
            os.fchown(fd, self.owner_uid, self.owner_gid)
            with os.fdopen(fd, "wb", closefd=True) as state_file:
                fd = None
                state_file.write(content)
                state_file.flush()
                os.fsync(state_file.fileno())
            os.replace(temporary, self.path)
            temporary = None
            directory_fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            raise GuardianError("Could not atomically write the Wi-Fi scan recovery journal") from exc
        finally:
            if fd is not None:
                os.close(fd)
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass

    def remove(self):
        self._ensure_directory()
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise GuardianError("Could not inspect the Wi-Fi scan recovery journal") from exc
        self._validate_file(info)
        try:
            os.unlink(self.path)
            directory_fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            raise GuardianError("Could not remove the recovered Wi-Fi scan journal") from exc


def network_identity_fingerprint(properties):
    identity = {key: properties[key] for key in _NETWORK_IDENTITY_FIELDS if key in properties}
    if "ssid" not in identity or any(not isinstance(value, str) for value in identity.values()):
        raise GuardianError("wpa_supplicant returned insufficient network identity properties")
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


class Busctl:
    """Small trusted system-bus adapter; it never invokes a shell."""

    def __init__(self, executable="/usr/bin/busctl", timeout=BUS_TIMEOUT):
        self.executable = executable
        self.timeout = timeout

    async def _run(self, *arguments, json_output=True):
        command = [self.executable, "--system", "--no-pager"]
        if json_output:
            command.append("--json=short")
        command.extend(arguments)
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
        except OSError as exc:
            raise GuardianError("Could not start trusted /usr/bin/busctl") from exc
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), self.timeout)
        except asyncio.TimeoutError as exc:
            if process.returncode is None:
                process.kill()
            await process.communicate()
            raise GuardianError("The trusted system-bus request timed out") from exc
        except BaseException:
            if process.returncode is None:
                process.kill()
            await process.communicate()
            raise
        if process.returncode != 0:
            error = stderr.decode("utf-8", errors="replace").lower()
            missing_owner = (
                "org.freedesktop.dbus.error.namehasnoowner" in error
                or "org.freedesktop.dbus.error.serviceunknown" in error
            )
            if (missing_owner and arguments[0] in ("get-property", "set-property")
                    and len(arguments) > 1 and _OWNER_RE.fullmatch(arguments[1])):
                raise NoSupplicantOwner("The original supplicant owner disappeared")
            if ("org.freedesktop.dbus.error.namehasnoowner" in error
                    and arguments[0] == "call" and len(arguments) > 4
                    and arguments[4] == "GetNameOwner"):
                raise NoSupplicantOwner("The supplicant has no D-Bus owner")
            raise GuardianError(
                "A trusted wpa_supplicant D-Bus request failed; check system-bus access"
            )
        try:
            return stdout.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GuardianError("The wpa_supplicant D-Bus response was not UTF-8") from exc

    async def _typed(self, *arguments):
        output = await self._run(*arguments, json_output=True)
        try:
            result = json.loads(output, object_pairs_hook=_decode_json_pairs)
        except (json.JSONDecodeError, ValueError) as exc:
            raise GuardianError("The wpa_supplicant D-Bus response was malformed") from exc
        if not isinstance(result, dict) or set(result) != {"type", "data"}:
            raise GuardianError("The wpa_supplicant D-Bus response had an unexpected format")
        return result["type"], result["data"]

    async def _property(self, owner, path, interface, name, signature):
        kind, data = await self._typed("get-property", owner, path, interface, name)
        if kind != signature:
            raise GuardianError(f"Unexpected D-Bus signature for {name}")
        return data

    async def owner(self):
        kind, values = await self._typed(
            "call", DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "NameHasOwner", "s", BUS_NAME
        )
        if (kind != "b" or not isinstance(values, list) or len(values) != 1
                or not isinstance(values[0], bool)):
            raise GuardianError("The system bus returned an invalid supplicant owner status")
        if not values[0]:
            return None
        try:
            kind, values = await self._typed(
                "call", DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "GetNameOwner", "s", BUS_NAME
            )
        except NoSupplicantOwner:
            return None
        if (kind != "s" or not isinstance(values, list) or len(values) != 1
                or not isinstance(values[0], str) or not _OWNER_RE.fullmatch(values[0])):
            raise GuardianError("The system bus returned an invalid supplicant owner")
        return values[0]

    async def interfaces(self, owner):
        result = await self._property(owner, ROOT_PATH, ROOT_INTERFACE, "Interfaces", "ao")
        if not isinstance(result, list) or any(not valid_object_path(path) for path in result):
            raise GuardianError("wpa_supplicant returned invalid interface paths")
        return result

    async def current_network(self, owner, interface):
        result = await self._property(owner, interface, INTERFACE_INTERFACE, "CurrentNetwork", "o")
        if not valid_object_path(result):
            raise GuardianError("wpa_supplicant returned an invalid current network path")
        return result

    async def networks(self, owner, interface):
        result = await self._property(owner, interface, INTERFACE_INTERFACE, "Networks", "ao")
        if not isinstance(result, list) or any(not valid_object_path(path) for path in result):
            raise GuardianError("wpa_supplicant returned invalid network paths")
        return result

    @staticmethod
    def _dictionary(data):
        if isinstance(data, dict):
            return data
        if isinstance(data, list):
            if all(isinstance(item, list) and len(item) == 2 for item in data):
                pairs = data
            elif len(data) % 2 == 0:
                pairs = [data[index:index + 2] for index in range(0, len(data), 2)]
            else:
                raise GuardianError("wpa_supplicant returned a malformed property dictionary")
            result = {}
            for key, value in pairs:
                if not isinstance(key, str) or key in result:
                    raise GuardianError("wpa_supplicant returned a malformed property dictionary")
                result[key] = value
            return result
        raise GuardianError("wpa_supplicant returned a malformed property dictionary")
    async def _network_config(self, owner, network):
        kind, data = await self._typed(
            "get-property", owner, network, NETWORK_INTERFACE, "Properties"
        )
        if kind != "a{sv}":
            raise GuardianError("Unexpected D-Bus signature for network Properties")
        values = self._dictionary(data)
        result = {}
        for key, value in values.items():
            if isinstance(value, dict) and set(value) == {"type", "data"}:
                if value["type"] != "s":
                    raise GuardianError(f"The per-network {key} property is not a string")
                value = value["data"]
            if not isinstance(value, str):
                raise GuardianError(f"The per-network {key} property is not a string")
            result[key] = value
        return result

    async def network_snapshot(self, owner, network):
        values = await self._network_config(owner, network)
        properties = {"bgscan": values["bgscan"]} if "bgscan" in values else {}
        return properties, network_identity_fingerprint(values)

    async def network_fingerprint(self, owner, network):
        return network_identity_fingerprint(await self._network_config(owner, network))

    @staticmethod
    def parse_monitor_signal(line):
        try:
            message = json.loads(line, object_pairs_hook=_decode_json_pairs)
        except (json.JSONDecodeError, ValueError) as exc:
            raise GuardianError("The supplicant signal monitor returned malformed JSON") from exc
        if not isinstance(message, dict) or message.get("type") != "signal":
            raise GuardianError("The supplicant signal monitor returned a malformed message")
        interface = message.get("interface")
        member = message.get("member")
        payload = message.get("payload")
        if interface == INTERFACE_INTERFACE and member in ("NetworkAdded", "NetworkRemoved"):
            owner = message.get("sender")
            signature = "oa{sv}" if member == "NetworkAdded" else "o"
            data = payload.get("data") if isinstance(payload, dict) else None
            if (not isinstance(owner, str) or not _OWNER_RE.fullmatch(owner)
                    or not valid_object_path(message.get("path"))
                    or not isinstance(payload, dict) or payload.get("type") != signature
                    or not isinstance(data, list) or len(data) != (2 if member == "NetworkAdded" else 1)
                    or not valid_object_path(data[0])):
                raise GuardianError("The supplicant signal monitor returned an invalid network event")
            return (member, owner, data[0])
        if interface == DBUS_INTERFACE and member == "NameOwnerChanged":
            data = payload.get("data") if isinstance(payload, dict) else None
            sender = message.get("sender")
            sender_valid = sender == DBUS_SERVICE or (
                isinstance(sender, str) and _OWNER_RE.fullmatch(sender)
            )
            if (not sender_valid or message.get("path") != DBUS_PATH
                    or not isinstance(payload, dict) or payload.get("type") != "sss"
                    or not isinstance(data, list) or len(data) != 3
                    or data[0] != BUS_NAME or not isinstance(data[1], str)
                    or not isinstance(data[2], str)):
                raise GuardianError("The system bus signal monitor returned an invalid owner event")
            old_owner, new_owner = data[1], data[2]
            if ((old_owner and not _OWNER_RE.fullmatch(old_owner))
                    or (new_owner and not _OWNER_RE.fullmatch(new_owner))):
                raise GuardianError("The system bus signal monitor returned an invalid owner name")
            return ("NameOwnerChanged", old_owner, new_owner)
        return None

    @staticmethod
    async def _read_diagnostic(stream):
        captured = bytearray()
        while chunk := await stream.read(4096):
            if len(captured) < 4096:
                captured.extend(chunk[:4096 - len(captured)])
        return bytes(captured)

    async def monitor_signals(self, ready):
        ready_socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        notify_path = f"@vibedeck-wifi-scan-{os.getpid()}-{time.monotonic_ns()}"
        ready_socket.setblocking(False)
        ready_socket.bind("\0" + notify_path[1:])
        process = None
        wait_task = receive_task = diagnostic_task = None
        try:
            command = [
                self.executable, "--system", "--no-pager", "--json=short",
                "--match", f"type='signal',interface='{INTERFACE_INTERFACE}',member='NetworkAdded'",
                "--match", f"type='signal',interface='{INTERFACE_INTERFACE}',member='NetworkRemoved'",
                "--match", f"type='signal',sender='{DBUS_SERVICE}',path='{DBUS_PATH}',interface='{DBUS_INTERFACE}',member='NameOwnerChanged',arg0='{BUS_NAME}'",
                "monitor",
            ]
            try:
                process = await asyncio.create_subprocess_exec(
                    *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "NOTIFY_SOCKET": notify_path},
                    limit=MAX_OUTPUT_LINE,
                )
            except OSError as exc:
                raise GuardianError("Could not start the trusted supplicant signal monitor") from exc
            diagnostic_task = asyncio.create_task(self._read_diagnostic(process.stderr))
            wait_task = asyncio.create_task(process.wait())
            receive_task = asyncio.create_task(
                asyncio.get_running_loop().sock_recv(ready_socket, 128)
            )
            done, _pending = await asyncio.wait(
                (receive_task, wait_task), timeout=self.timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if receive_task not in done:
                detail = ""
                if wait_task.done():
                    diagnostic = await diagnostic_task
                    detail = diagnostic.decode("utf-8", errors="replace").strip()
                raise GuardianError(
                    "The supplicant signal monitor did not become ready"
                    + (f": {detail}" if detail else "")
                )
            notification = receive_task.result()
            if b"READY=1" not in notification.splitlines() or process.returncode is not None:
                raise GuardianError("The supplicant signal monitor failed during startup")
            ready.set()
            receive_task.cancel()
            await asyncio.gather(receive_task, return_exceptions=True)
            while line := await process.stdout.readline():
                event = self.parse_monitor_signal(line)
                if event is not None:
                    yield event
            await wait_task
            diagnostic = await diagnostic_task
            detail = diagnostic.decode("utf-8", errors="replace").strip()
            raise GuardianError(
                "The supplicant signal monitor stopped unexpectedly"
                + (f": {detail}" if detail else "")
            )
        finally:
            ready_socket.close()
            if receive_task is not None and not receive_task.done():
                receive_task.cancel()
                await asyncio.gather(receive_task, return_exceptions=True)
            if process is not None and process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(asyncio.shield(process.wait()), CHILD_TERM_GRACE)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
            if wait_task is not None:
                await asyncio.gather(wait_task, return_exceptions=True)
            if diagnostic_task is not None:
                await asyncio.gather(diagnostic_task, return_exceptions=True)


    async def network_properties(self, owner, network):
        values = await self._network_config(owner, network)
        return {"bgscan": values["bgscan"]} if "bgscan" in values else {}

    async def global_bgscan(self, owner, interface):
        value = await self._property(owner, interface, INTERFACE_INTERFACE, "Bgscan", "s")
        if not isinstance(value, str):
            raise GuardianError("The interface-global Bgscan property is not a string")
        return value

    async def set_bgscan(self, owner, network, value):
        await self._run(
            "set-property", owner, network, NETWORK_INTERFACE, "Properties", "a{sv}",
            "1", "bgscan", "s", value, json_output=False,
        )


class ScanLease:
    def __init__(self, guardian, session):
        self.guardian = guardian
        self.session = session
        self.released = False

    async def release(self):
        await asyncio.shield(self.guardian._release(self))


class ScanGuardian:
    def __init__(self, bus=None, state_path=STATE_PATH, coverage_interval=COVERAGE_INTERVAL):
        self.bus = bus or Busctl()
        self.store = StateStore(state_path)
        self.coverage_interval = coverage_interval
        self._lock = asyncio.Lock()
        self._active_count = 0
        self._coverage = None
        self._scan_state = ()
        self._leases = set()
        self._monitor_task = None
        self._blocked = False
        self.fatal_event = asyncio.Event()
        self._draining = False
        self._coverage_generation = 0
        self._network_generations = {}
        self._invalidated_networks = set()
        self._invalidated_owners = set()
        self._pending_entries = ()
        self._pending_scan_state = ()
        self._journal_lock = asyncio.Lock()
        self._signal_task = None
        self._signal_error = None

    async def _read_coverage(self):
        owner = await self.bus.owner()
        if owner is None:
            return None, ()
        if not isinstance(owner, str) or not _OWNER_RE.fullmatch(owner):
            raise GuardianError("wpa_supplicant returned an invalid unique D-Bus owner")
        networks = []
        try:
            for interface in await self.bus.interfaces(owner):
                if not valid_object_path(interface):
                    raise GuardianError("wpa_supplicant returned an invalid interface path")
                network = await self.bus.current_network(owner, interface)
                if network == "/":
                    continue
                if not valid_object_path(network):
                    raise GuardianError("wpa_supplicant returned an invalid current network path")
                networks.append((interface, network))
        except NoSupplicantOwner as exc:
            if await self.bus.owner() is None:
                return None, ()
            raise GuardianError(
                "The supplicant owner changed during Wi-Fi coverage verification"
            ) from exc
        observed = tuple(sorted(set(networks)))
        return (owner if observed else None), observed

    async def _snapshot(self, coverage):
        owner, active = coverage
        entries = []
        scan_state = []
        if owner is None:
            return entries, tuple(scan_state)
        for interface, network in active:
            properties, fingerprint = await self.bus.network_snapshot(owner, network)
            generation = self._network_generations.get((owner, network), 0)
            identity = {"owner": owner, "interface": interface, "network": network,
                        "fingerprint": fingerprint, "generation": generation}
            if "bgscan" in properties:
                original = decode_bgscan_value(properties["bgscan"])
                if original:
                    entries.append({**identity, "original": original, "invalidated": False})
                scan_state.append({**identity, "present": True})
                continue
            global_value = decode_bgscan_value(await self.bus.global_bgscan(owner, interface))
            if global_value:
                raise GuardianError(
                    "This network has no per-network bgscan value and inherits a non-empty "
                    "interface default that cannot be restored exactly"
                )
            scan_state.append({**identity, "present": False})
        return entries, tuple(scan_state)

    async def _verify_scan_state(self, scan_state):
        for item in scan_state:
            if not self._generation_current(item):
                raise GuardianError("The covered supplicant network object was replaced")
            properties, fingerprint = await self.bus.network_snapshot(item["owner"], item["network"])
            if fingerprint != item["fingerprint"]:
                raise GuardianError("The covered supplicant network identity changed")
            if item["present"]:
                if "bgscan" not in properties or decode_bgscan_value(properties["bgscan"]) != "":
                    raise GuardianError("The runtime bgscan value changed during the stream")
            else:
                if "bgscan" in properties:
                    raise GuardianError("The runtime bgscan value changed during the stream")
                global_value = decode_bgscan_value(
                    await self.bus.global_bgscan(item["owner"], item["interface"])
                )
                if global_value:
                    raise GuardianError("The interface-global bgscan value changed during the stream")
    def _generation_current(self, entry):
        key = (entry["owner"], entry["network"])
        generation = self._network_generations.get(key)
        return (key not in self._invalidated_networks
                and entry["owner"] not in self._invalidated_owners
                and (generation is None or generation == entry["generation"]))

    async def _ensure_signal_monitor(self):
        if self._signal_task is not None and not self._signal_task.done():
            if self._signal_error is not None:
                raise GuardianError("The supplicant network change monitor is unavailable")
            return
        self._signal_error = None
        ready = asyncio.Event()
        self._signal_task = asyncio.create_task(self._run_signal_monitor(ready))
        try:
            await asyncio.wait_for(ready.wait(), BUS_TIMEOUT + 1)
        except asyncio.TimeoutError as exc:
            self._signal_task.cancel()
            await asyncio.gather(self._signal_task, return_exceptions=True)
            self._signal_task = None
            raise GuardianError("The supplicant network change monitor did not start") from exc
        if self._signal_error is not None:
            raise GuardianError("Could not monitor supplicant network changes") from self._signal_error

    async def _run_signal_monitor(self, ready):
        try:
            async for event in self.bus.monitor_signals(ready):
                await self._process_signal(event)
            raise GuardianError("The supplicant network change monitor stopped unexpectedly")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._signal_error = exc
            self._draining = True
            self._coverage_generation += 1
            self._cancel_active_sessions(
                "Supplicant network changes could not be monitored; the stream was stopped"
            )
        finally:
            ready.set()

    async def _process_signal(self, event):
        if not event:
            return
        kind = event[0]
        if kind == "NameOwnerChanged":
            if event[1]:
                await self._invalidate_owner(event[1])
            return
        _, owner, network = event
        await self._invalidate_network(owner, network)
        if kind == "NetworkAdded":
            self._invalidated_networks.discard((owner, network))

    async def _invalidate_network(self, owner, network):
        key = (owner, network)
        pending_entries = [
            entry for entry in self._pending_entries
            if (entry["owner"], entry["network"]) == key
        ]
        pending_state = [
            entry for entry in self._pending_scan_state
            if (entry["owner"], entry["network"]) == key
        ]
        generation = max(
            [self._network_generations.get(key, 0)]
            + [entry["generation"] for entry in pending_entries + pending_state]
        ) + 1
        self._network_generations[key] = generation
        self._invalidated_networks.add(key)
        for entry in pending_entries:
            entry["generation"] = generation
            entry["invalidated"] = True
        for entry in pending_state:
            entry["generation"] = generation
        relevant = bool(pending_entries or pending_state)
        async with self._journal_lock:
            entries = self.store.read()
            matching = [entry for entry in entries
                        if (entry["owner"], entry["network"]) == key]
            if matching:
                relevant = True
                generation = max(
                    [generation] + [entry["generation"] + 1 for entry in matching]
                )
                self._network_generations[key] = generation
                for entry in matching:
                    entry["generation"] = generation
                    entry["invalidated"] = True
                for entry in pending_entries + pending_state:
                    entry["generation"] = generation
                self.store.write(entries)
        relevant = relevant or any(
            (entry["owner"], entry["network"]) == key for entry in self._scan_state
        )
        if relevant:
            self._draining = True
            self._coverage_generation += 1
            self._cancel_active_sessions(
                "A covered supplicant network was removed or replaced; the stream was stopped"
            )

    async def _invalidate_owner(self, owner):
        self._invalidated_owners.add(owner)
        relevant = self._coverage is not None and self._coverage[0] == owner
        pending_entries = [entry for entry in self._pending_entries if entry["owner"] == owner]
        pending_state = [entry for entry in self._pending_scan_state if entry["owner"] == owner]
        for entry in pending_entries:
            entry["invalidated"] = True
        relevant = relevant or bool(pending_entries or pending_state)
        async with self._journal_lock:
            entries = self.store.read()
            matching = [entry for entry in entries if entry["owner"] == owner]
            keys = {(owner, entry["network"]) for entry in matching + pending_entries}
            for key in keys:
                self._invalidated_networks.add(key)
                generations = [self._network_generations.get(key, 0)]
                generations.extend(entry["generation"] + 1 for entry in matching
                                   if (owner, entry["network"]) == key)
                generations.extend(entry["generation"] + 1 for entry in pending_entries
                                   if (owner, entry["network"]) == key)
                self._network_generations[key] = max(generations)
            changed = False
            for entry in matching:
                relevant = True
                entry["generation"] = self._network_generations[(owner, entry["network"])]
                entry["invalidated"] = True
                changed = True
            for entry in pending_entries:
                entry["generation"] = self._network_generations[(owner, entry["network"])]
            for entry in pending_state:
                self._invalidated_networks.add((owner, entry["network"]))
                entry["generation"] = self._network_generations.get((owner, entry["network"]), 0)
            if changed:
                self.store.write(entries)
        relevant = relevant or any(entry["owner"] == owner for entry in self._scan_state)
        if relevant:
            self._draining = True
            self._coverage_generation += 1
            self._cancel_active_sessions(
                "The supplicant owner changed; the stream was stopped to preserve scan state"
            )


    async def _close_signal_monitor(self):
        task, self._signal_task = self._signal_task, None
        if task is not None:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def close(self):
        if self._monitor_task is not None:
            self._monitor_task.cancel()
            await asyncio.gather(self._monitor_task, return_exceptions=True)
            self._monitor_task = None
        await self._close_signal_monitor()

    def _cancel_active_sessions(self, reason):
        for lease in tuple(self._leases):
            if lease.session is not None:
                lease.session.request_cancel(reason, is_error=True)

    async def _monitor(self, expected, scan_state):
        try:
            while self._active_count:
                await asyncio.sleep(self.coverage_interval)
                if not self._active_count:
                    return
                try:
                    current = await self._read_coverage()
                    if current != expected:
                        self._draining = True
                        self._coverage_generation += 1
                        self._cancel_active_sessions(
                            "The active Wi-Fi connection changed; the stream was stopped to preserve scan state"
                        )
                        return
                    await self._verify_scan_state(scan_state)
                except Exception:
                    self._draining = True
                    self._coverage_generation += 1
                    self._cancel_active_sessions(
                        "Wi-Fi scan state could not be verified; the stream was stopped to preserve scan state"
                    )
                    return
        except asyncio.CancelledError:
            raise
    async def recover(self):
        async with self._lock:
            if self._active_count:
                raise GuardianError("Cannot recover scan state while stream leases are active")
            entries = self.store.read()
            if any(not entry["invalidated"] for entry in entries):
                await self._ensure_signal_monitor()
            await self._recover_journal()
            await self._close_signal_monitor()

    async def _recover_journal(self):
        entries = self.store.read()
        if not entries:
            self.store.remove()
            return
        unresolved = False
        for entry in entries:
            if entry["invalidated"] or not self._generation_current(entry):
                continue
            try:
                await self._restore_entry(entry)
            except Exception:
                unresolved = True
        if unresolved:
            raise GuardianError(
                "A previous Wi-Fi scan change could not be restored; its recovery journal "
                "was kept and no new stream lease is allowed"
            )
        async with self._journal_lock:
            self.store.remove()

    async def _current_bgscan(self, owner, network):
        properties = await self.bus.network_properties(owner, network)
        if "bgscan" not in properties:
            return None
        return decode_bgscan_value(properties["bgscan"])

    async def _entry_exists(self, entry):
        if entry["invalidated"] or not self._generation_current(entry):
            return False
        owner = await self.bus.owner()
        if owner is None or owner != entry["owner"]:
            return False
        try:
            interfaces = await self.bus.interfaces(owner)
            if entry["interface"] not in interfaces:
                return False
            if entry["network"] not in await self.bus.networks(owner, entry["interface"]):
                return False
            return await self.bus.network_fingerprint(owner, entry["network"]) == entry["fingerprint"]
        except NoSupplicantOwner:
            if await self.bus.owner() != owner:
                return False
            raise

    async def _restore_entry(self, entry):
        if entry["invalidated"] or not self._generation_current(entry):
            return
        if not await self._entry_exists(entry):
            return
        owner = entry["owner"]
        try:
            current = await self._current_bgscan(owner, entry["network"])
        except UnsafeBgscanValue:
            return
        except GuardianError as exc:
            if not await self._entry_exists(entry):
                return
            raise GuardianError("Could not read the runtime bgscan value during recovery") from exc
        if current != "" or not self._generation_current(entry):
            return
        if not await self._entry_exists(entry):
            return
        try:
            await self.bus.set_bgscan(owner, entry["network"], entry["original"])
        except Exception:
            if not await self._entry_exists(entry):
                return
            try:
                current = await self._current_bgscan(owner, entry["network"])
            except UnsafeBgscanValue:
                return
            except Exception as exc:
                raise GuardianError("Could not verify an ambiguous bgscan restore") from exc
            if current == "":
                raise GuardianError("The runtime bgscan restore did not complete")
            return
        if not await self._entry_exists(entry):
            return
        try:
            current = await self._current_bgscan(owner, entry["network"])
        except UnsafeBgscanValue:
            return
        except GuardianError as exc:
            if not await self._entry_exists(entry):
                return
            raise GuardianError("Could not verify the restored runtime bgscan value") from exc
        if current == "":
            raise GuardianError("The runtime bgscan restore did not take effect")
    async def acquire(self, session=None):
        async with self._lock:
            if self._blocked:
                raise GuardianError("The guardian is stopping after an owned process cleanup failure")
            if self._active_count:
                if self._draining:
                    raise GuardianError("The guardian is draining existing streams after a coverage failure")
                generation = self._coverage_generation
                try:
                    current = await self._read_coverage()
                except Exception as exc:
                    self._draining = True
                    self._coverage_generation += 1
                    self._cancel_active_sessions(
                        "Wi-Fi connection state could not be verified; the stream was stopped"
                    )
                    raise GuardianError("Could not verify the active Wi-Fi connection") from exc
                if current != self._coverage:
                    self._draining = True
                    self._coverage_generation += 1
                    self._cancel_active_sessions(
                        "The active Wi-Fi connection changed; the stream was stopped to preserve scan state"
                    )
                    raise GuardianError("The active Wi-Fi connection changed during a stream")
                try:
                    await self._verify_scan_state(self._scan_state)
                except Exception as exc:
                    self._draining = True
                    self._coverage_generation += 1
                    self._cancel_active_sessions(
                        "The runtime bgscan state changed; the stream was stopped to preserve scan state"
                    )
                    raise GuardianError("The runtime bgscan state changed during a stream") from exc
                if self._draining or generation != self._coverage_generation:
                    raise GuardianError("The guardian is draining existing streams after a coverage change")
                lease = ScanLease(self, session)
                self._leases.add(lease)
                self._active_count += 1
                return lease

            await self._ensure_signal_monitor()
            await self._recover_journal()
            if self._signal_error is not None:
                raise GuardianError("Could not monitor supplicant network changes") from self._signal_error
            self._draining = False
            generation = self._coverage_generation
            coverage = await self._read_coverage()
            try:
                entries, scan_state = await self._snapshot(coverage)
            except NoSupplicantOwner as exc:
                if await self.bus.owner() is not None:
                    raise GuardianError("The supplicant owner changed during scan preflight") from exc
                coverage = (None, ())
                entries, scan_state = [], ()

            self._pending_entries = tuple(entries)
            self._pending_scan_state = tuple(scan_state)

            def ensure_transaction_current():
                if (self._signal_error is not None or self._draining
                        or generation != self._coverage_generation):
                    raise GuardianError("Wi-Fi coverage changed during scan suppression")
                if any(not self._generation_current(item) for item in scan_state):
                    raise GuardianError("The covered supplicant network object was replaced")

            try:
                if entries:
                    async with self._journal_lock:
                        for entry in entries:
                            if not self._generation_current(entry):
                                entry["invalidated"] = True
                        self.store.write(entries)
                ensure_transaction_current()
                for entry in entries:
                    ensure_transaction_current()
                    if entry["invalidated"] or not self._generation_current(entry):
                        raise GuardianError("The covered supplicant network object was replaced")
                    if await self._read_coverage() != coverage:
                        raise GuardianError("The connected Wi-Fi network changed during scan suppression")
                    if await self.bus.current_network(entry["owner"], entry["interface"]) != entry["network"]:
                        raise GuardianError("The connected Wi-Fi network changed during scan suppression")
                    current = await self._current_bgscan(entry["owner"], entry["network"])
                    if current != entry["original"]:
                        raise GuardianError("The runtime bgscan value changed during scan suppression")
                    ensure_transaction_current()
                    await self.bus.set_bgscan(entry["owner"], entry["network"], "")
                    ensure_transaction_current()
                    if await self._current_bgscan(entry["owner"], entry["network"]) != "":
                        raise GuardianError("The supplicant did not disable the runtime bgscan value")
                if await self._read_coverage() != coverage:
                    raise GuardianError("The connected Wi-Fi network changed during scan suppression")
                await self._verify_scan_state(scan_state)
                await asyncio.sleep(0)
                ensure_transaction_current()
            except Exception as exc:
                try:
                    await self._recover_journal()
                except Exception as restore_exc:
                    raise GuardianError(
                        "Could not pause background Wi-Fi scanning and recovery remains pending"
                    ) from restore_exc
                if isinstance(exc, GuardianError):
                    raise
                raise GuardianError("Could not pause background Wi-Fi scanning") from exc
            finally:
                self._pending_entries = ()
                self._pending_scan_state = ()

            self._coverage = coverage
            self._scan_state = scan_state
            self._active_count = 1
            lease = ScanLease(self, session)
            self._leases.add(lease)
            self._monitor_task = asyncio.create_task(self._monitor(coverage, scan_state))
            return lease

    async def _release(self, lease):
        async with self._lock:
            if lease.released:
                return
            lease.released = True
            if lease not in self._leases:
                return
            self._leases.remove(lease)
            self._active_count -= 1
            if self._active_count > 0:
                return
            monitor, self._monitor_task = self._monitor_task, None
            self._coverage = None
            self._scan_state = ()
            if monitor is not None:
                monitor.cancel()
                await asyncio.gather(monitor, return_exceptions=True)
            if self._blocked:
                return
            await self._recover_journal()
            await self._close_signal_monitor()

    async def abandon(self, lease, reason):
        async with self._lock:
            if lease.released:
                return
            lease.released = True
            if lease in self._leases:
                self._leases.remove(lease)
                self._active_count -= 1
            self._blocked = True
            self._coverage = None
            self._scan_state = ()
            self.fatal_event.set()
            self._cancel_active_sessions(reason)


async def spawn_user_process(argv, requested_env, account):
    environment = {}
    for key, value in requested_env.items():
        if key != "LD_LIBRARY_PATH":
            environment[key] = value
    environment["HOME"] = account.home
    environment["USER"] = account.name
    environment["LOGNAME"] = account.name
    environment.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    # The guardian launches on the host, outside Steam's pressure-vessel mounts.
    runtime_dir = environment.get("XDG_RUNTIME_DIR", f"/run/user/{account.uid}")
    if runtime_dir.startswith("/run/pressure-vessel/"):
        runtime_dir = f"/run/user/{account.uid}"
    environment["XDG_RUNTIME_DIR"] = runtime_dir
    if environment.get("DBUS_SESSION_BUS_ADDRESS", "").startswith("unix:path=/run/pressure-vessel/"):
        environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={runtime_dir}/bus"
    if environment.get("PULSE_SERVER", "").startswith("unix:/run/pressure-vessel/"):
        environment["PULSE_SERVER"] = f"unix:{runtime_dir}/pulse/native"
    if environment.get("PULSE_COOKIE", "").startswith("/run/pressure-vessel/"):
        environment.pop("PULSE_COOKIE")
    if environment.get("container") == "pressure-vessel":
        environment.pop("container")
    for name in ("GBM_BACKENDS_PATH", "LIBGL_DRIVERS_PATH", "LIBVA_DRIVERS_PATH",
                 "__EGL_VENDOR_LIBRARY_DIRS", "VK_ICD_FILENAMES", "VK_DRIVER_FILES"):
        if any(path.startswith(("/usr/lib/pressure-vessel/", "/run/pressure-vessel/"))
               for path in environment.get(name, "").split(":")):
            environment.pop(name)
    return await asyncio.create_subprocess_exec(
        *argv,
        cwd=account.home,
        env=environment,
        user=account.uid,
        group=account.gid,
        extra_groups=account.groups,
        start_new_session=True,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        limit=MAX_OUTPUT_LINE,
    )


def _group_exists(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def terminate_owned_group(process):
    pgid = process.pid
    if not _group_exists(pgid):
        await process.wait()
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        await asyncio.wait_for(process.wait(), CHILD_TERM_GRACE)
    except asyncio.TimeoutError:
        pass
    deadline = time.monotonic() + CHILD_TERM_GRACE
    while _group_exists(pgid) and time.monotonic() < deadline:
        await asyncio.sleep(0.05)
    if _group_exists(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + CHILD_KILL_GRACE
        while _group_exists(pgid) and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
    try:
        await asyncio.wait_for(process.wait(), CHILD_KILL_GRACE)
    except asyncio.TimeoutError as exc:
        raise GuardianError("The owned stream launcher did not exit after SIGKILL") from exc
    if _group_exists(pgid):
        raise GuardianError("An owned stream process group could not be stopped")


class LaunchSession:
    def __init__(self, guardian, reader, writer, account, request):
        self.guardian = guardian
        self.reader = reader
        self.writer = writer
        self.account = account
        self.request = request
        self.stop_event = asyncio.Event()
        self.stop_reason = None
        self.stop_is_error = False
        self.client_open = True
        self.first_packet = asyncio.Event()
        self.terminal_marker = asyncio.Event()
        self.lease = None
        self.process = None
        self.returncode = None
        self.failure = None
        self.cleanup_failure = None
        self._output_task = None
        self.spawn_time = None
        self.finished = asyncio.get_running_loop().create_future()

    def request_cancel(self, reason, is_error=False):
        if not self.stop_event.is_set():
            self.stop_reason = reason
            self.stop_is_error = is_error
            self.stop_event.set()

    async def _watch_client(self):
        try:
            message = await read_json_line(self.reader)
        except ProtocolError as exc:
            if "peer closed" in str(exc) or "ended before its newline" in str(exc):
                self.client_open = False
                self.request_cancel("The stream client disconnected")
            else:
                self.request_cancel("Invalid session control message", is_error=True)
            return
        if message == {"cancel": True}:
            self.request_cancel("The stream was cancelled by the client")
        else:
            self.request_cancel("Unexpected session control message", is_error=True)

    async def _send(self, message):
        if not self.client_open:
            return False
        try:
            await write_json_line(self.writer, message)
            return True
        except (OSError, ConnectionError, asyncio.TimeoutError, RuntimeError):
            self.client_open = False
            self.request_cancel("The stream client disconnected")
            return False

    async def _pump_output(self):
        try:
            while True:
                line = await self.process.stdout.readline()
                if not line:
                    return
                if b"Received first video packet" in line:
                    self.first_packet.set()
                if b"Connection terminated:" in line:
                    self.terminal_marker.set()
                text = line.decode("utf-8", errors="replace")
                if not await self._send({"output": text}):
                    return
        except (ValueError, asyncio.LimitOverrunError):
            self.request_cancel("The stream client produced an output line that is too large", is_error=True)
        except (OSError, ConnectionError, asyncio.CancelledError):
            if not self.stop_event.is_set():
                self.request_cancel("The stream output could not be read", is_error=True)
            if isinstance(sys.exc_info()[1], asyncio.CancelledError):
                raise

    async def _manage_process(self):
        process = self.process
        self._output_task = asyncio.create_task(self._pump_output())
        wait_task = asyncio.create_task(process.wait())
        stop_task = asyncio.create_task(self.stop_event.wait())
        first_task = asyncio.create_task(self.first_packet.wait())
        terminal_task = asyncio.create_task(self.terminal_marker.wait())
        startup_deadline = self.spawn_time + self.request["startup_timeout"]
        terminate = False
        try:
            while True:
                if self.stop_event.is_set():
                    terminate = process.returncode is None or _group_exists(process.pid)
                    if self.stop_is_error:
                        self.failure = self.stop_reason
                    break
                if self.terminal_marker.is_set():
                    done, _pending = await asyncio.wait(
                        (wait_task, stop_task), timeout=TERMINAL_GRACE,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if wait_task not in done:
                        terminate = True
                    break
                if wait_task.done():
                    break
                if self._output_task.done():
                    if self._output_task.exception() is not None:
                        self.failure = "Could not relay stream output to the client"
                        terminate = process.returncode is None or _group_exists(process.pid)
                        break
                    if process.returncode is None:
                        try:
                            await asyncio.wait_for(asyncio.shield(wait_task), 0.05)
                        except asyncio.TimeoutError:
                            self.failure = "The stream client's stdout closed while the process was still running"
                            terminate = True
                            break
                    else:
                        break
                if not self.first_packet.is_set() and time.monotonic() >= startup_deadline:
                    self.failure = "The stream client did not reach the first video packet before the startup timeout"
                    terminate = True
                    break
                watched = {wait_task, stop_task, terminal_task, self._output_task}
                timeout = None
                if not self.first_packet.is_set():
                    watched.add(first_task)
                    timeout = max(0.0, startup_deadline - time.monotonic())
                await asyncio.wait(watched, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)

            if terminate:
                await terminate_owned_group(process)
            else:
                await wait_task
                if _group_exists(process.pid):
                    await terminate_owned_group(process)
            self.returncode = process.returncode
            try:
                await asyncio.wait_for(self._output_task, OUTPUT_EOF_GRACE)
            except asyncio.TimeoutError:
                self.failure = self.failure or "The stream output could not be fully drained"
                self._output_task.cancel()
                await asyncio.gather(self._output_task, return_exceptions=True)
            if self._output_task.done() and not self._output_task.cancelled():
                try:
                    if self._output_task.exception() is not None:
                        self.failure = self.failure or "Could not relay stream output to the client"
                except asyncio.CancelledError:
                    pass
            if self.stop_event.is_set() and self.stop_is_error:
                self.failure = self.failure or self.stop_reason
            return self.returncode
        finally:
            for task in (wait_task, stop_task, first_task, terminal_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(wait_task, stop_task, first_task, terminal_task,
                                 return_exceptions=True)

    async def run(self):
        watch_task = asyncio.create_task(self._watch_client())
        process_stopped = True
        try:
            if not self.stop_event.is_set():
                self.lease = await self.guardian.acquire(self)
            if self.lease is not None and not self.stop_event.is_set():
                try:
                    self.process = await spawn_user_process(
                        self.request["argv"], self.request["env"], self.account
                    )
                except (OSError, ValueError, PermissionError) as exc:
                    raise GuardianError(f"Could not start the stream client: {exc}") from exc
                self.spawn_time = time.monotonic()
                process_stopped = False
                if self.stop_event.is_set():
                    await terminate_owned_group(self.process)
                    self.returncode = self.process.returncode
                    process_stopped = True
                else:
                    await self._send({"pid": self.process.pid})
                    if self.stop_event.is_set():
                        await terminate_owned_group(self.process)
                        self.returncode = self.process.returncode
                        process_stopped = True
                    else:
                        self.returncode = await self._manage_process()
                        process_stopped = not _group_exists(self.process.pid)
                        if not process_stopped:
                            raise GuardianError("An owned stream process group is still running")
            elif self.stop_event.is_set() and self.stop_is_error:
                self.failure = self.stop_reason
        except GuardianError as exc:
            self.failure = str(exc)
        except Exception:
            self.failure = "The Wi-Fi scan guardian failed while starting the stream"
        finally:
            if self.process is not None and not process_stopped:
                try:
                    await terminate_owned_group(self.process)
                    self.returncode = self.process.returncode
                    process_stopped = True
                except Exception:
                    reason = "The guardian could not stop an owned stream process group"
                    self.cleanup_failure = reason
                    self.failure = reason
                    if self.lease is not None:
                        await self.guardian.abandon(self.lease, reason)
                        self.lease = None
            if self.process is not None and process_stopped:
                if self._output_task is not None and not self._output_task.done():
                    self._output_task.cancel()
                    await asyncio.gather(self._output_task, return_exceptions=True)
                try:
                    await asyncio.wait_for(self.process.communicate(), OUTPUT_EOF_GRACE)
                except asyncio.TimeoutError:
                    reason = "The stream's output remained open after process cleanup"
                    self.cleanup_failure = reason
                    self.failure = reason
                    if self.lease is not None:
                        await self.guardian.abandon(self.lease, reason)
                        self.lease = None
            if self.lease is not None:
                try:
                    await self.lease.release()
                except Exception:
                    self.cleanup_failure = (
                        "Background Wi-Fi scan restoration failed; the recovery journal was kept"
                    )
                    self.failure = self.cleanup_failure
            if not watch_task.done():
                watch_task.cancel()
            await asyncio.gather(watch_task, return_exceptions=True)
            if self.client_open:
                try:
                    if self.failure:
                        await self._send({"error": self.failure})
                    else:
                        await self._send({"returncode": self.returncode if self.returncode is not None else 0})
                except Exception:
                    pass
            if not self.finished.done():
                self.finished.set_result(self.failure)


class GuardianServer:
    def __init__(self, guardian, account):
        self.guardian = guardian
        self.account = account
        self.sessions = set()
        self._cancel_all_lock = asyncio.Lock()
        self._canceling = False

    @staticmethod
    def peer_uid(peer_socket):
        if not hasattr(socket, "SO_PEERCRED"):
            raise GuardianError("SO_PEERCRED is required for Wi-Fi scan guardian authentication")
        credentials = peer_socket.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", credentials)
        return uid

    async def _reply_error(self, writer, message):
        try:
            await write_json_line(writer, {"error": message})
        except Exception:
            pass

    async def _cancel_all(self, writer):
        async with self._cancel_all_lock:
            self._canceling = True
            try:
                sessions = tuple(self.sessions)
                for session in sessions:
                    session.request_cancel("The stream was cancelled by a cancel_all request")
                if sessions:
                    await asyncio.gather(*(session.finished for session in sessions), return_exceptions=True)
                errors = [session.cleanup_failure for session in sessions if session.cleanup_failure]
            finally:
                self._canceling = False
            if errors:
                await self._reply_error(writer, errors[0])
            else:
                try:
                    await write_json_line(writer, {"returncode": 0})
                except Exception:
                    pass

    async def handle_connection(self, reader, writer):
        try:
            peer_socket = writer.get_extra_info("socket")
            try:
                peer_uid = self.peer_uid(peer_socket)
            except Exception:
                await self._reply_error(writer, "Could not authenticate the IPC peer credentials")
                return
            if peer_uid != self.account.uid:
                await self._reply_error(writer, "Only the configured stream user may use this guardian")
                return
            try:
                request = validate_launch_request(await read_json_line(reader, REQUEST_TIMEOUT))
            except GuardianError as exc:
                await self._reply_error(writer, str(exc))
                return
            if request.get("cancel_all"):
                await self._cancel_all(writer)
                return
            if self._canceling:
                await self._reply_error(writer, "The guardian is cancelling active streams; retry shortly")
                return
            session = LaunchSession(self.guardian, reader, writer, self.account, request)
            self.sessions.add(session)
            try:
                await session.run()
            finally:
                self.sessions.discard(session)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def serve(self, listener):
        server = await asyncio.start_server(
            self.handle_connection, sock=listener, limit=MAX_REQUEST_BYTES + 1
        )
        serve_task = asyncio.create_task(server.serve_forever())
        fatal_task = asyncio.create_task(self.guardian.fatal_event.wait())
        done, _pending = await asyncio.wait(
            (serve_task, fatal_task), return_when=asyncio.FIRST_COMPLETED
        )
        if fatal_task in done and self.guardian.fatal_event.is_set():
            server.close()
            await server.wait_closed()
            serve_task.cancel()
            await asyncio.gather(serve_task, return_exceptions=True)
            sessions = tuple(self.sessions)
            for session in sessions:
                session.request_cancel("The guardian is stopping after an owned process cleanup failure",
                                       is_error=True)
            if sessions:
                await asyncio.gather(*(session.finished for session in sessions), return_exceptions=True)
            return 1
        fatal_task.cancel()
        await asyncio.gather(fatal_task, return_exceptions=True)
        return 0


def activated_listener():
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise GuardianError("The guardian must be started by its systemd socket unit")
    try:
        listener = socket.socket(fileno=3)
    except OSError as exc:
        raise GuardianError("The systemd activation socket on fd 3 is unavailable") from exc
    if (listener.family != socket.AF_UNIX or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
            or listener.getsockname() != SOCKET_PATH):
        listener.close()
        raise GuardianError("The inherited fd 3 is not the configured Wi-Fi guardian listener")
    listener.setblocking(False)
    return listener


async def async_main(args):
    if os.geteuid() != 0:
        raise GuardianError("The Wi-Fi scan guardian must run as root")
    guardian = ScanGuardian()
    try:
        if args.restore:
            await guardian.recover()
            return 0
        account = account_for_name(args.user)
        await guardian.recover()
        listener = activated_listener()
        return await GuardianServer(guardian, account).serve(listener)
    finally:
        await guardian.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user", required=True, help="configured non-root stream account")
    parser.add_argument("--restore", action="store_true", help="restore and remove the runtime journal")
    args = parser.parse_args(argv)
    try:
        return asyncio.run(async_main(args))
    except GuardianError as exc:
        print(f"vibedeck-wifi-scan: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
