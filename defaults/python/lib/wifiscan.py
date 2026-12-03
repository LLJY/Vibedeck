import asyncio
import json
import math
import os
import socket
from pathlib import Path
from shlex import quote

SOCKET_PATH = "/run/vibedeck-wifi-scan.sock"
_DEFAULT_STARTUP_TIMEOUT = 30.0
_CANCEL_CONNECT_TIMEOUT = 5.0
_MAX_FRAME_SIZE = 1 << 20
_MAX_OUTPUT_BUFFER = 1 << 20


def _protocol_error(detail: str) -> RuntimeError:
    return RuntimeError(f"Wi-Fi scan guard protocol error: {detail}")


def _helper_error(response: dict) -> RuntimeError:
    if set(response) != {"error"} or not isinstance(response.get("error"), str):
        return _protocol_error("invalid error response")
    detail = response["error"] or "unspecified helper error"
    return RuntimeError(f"Wi-Fi scan guard failed: {detail}")


def _encode_message(message: dict) -> bytes:
    line = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(line) > _MAX_FRAME_SIZE:
        raise ValueError("Wi-Fi scan guard request is too large")
    return line


async def _read_message(reader: asyncio.StreamReader) -> dict | None:
    try:
        line = await reader.readline()
    except (asyncio.LimitOverrunError, ValueError) as error:
        raise _protocol_error("response frame is too large") from error
    if not line:
        return None
    if not line.endswith(b"\n"):
        raise _protocol_error("response frame was truncated")
    try:
        response = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise _protocol_error("response was not valid JSON") from error
    if not isinstance(response, dict):
        raise _protocol_error("response must be a JSON object")
    return response


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass


async def _await_cleanup(task: asyncio.Task):
    cancellation = None
    while True:
        try:
            result = await asyncio.shield(task)
        except asyncio.CancelledError as error:
            if task.done() and task.cancelled():
                raise
            cancellation = error
        else:
            if cancellation is not None:
                raise cancellation
            return result


class ManagedProcess:
    def __init__(self, pid: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.pid = pid
        self.stdout = asyncio.StreamReader(limit=_MAX_FRAME_SIZE)
        self.returncode: int | None = None
        self._writer = writer
        self._completion = asyncio.get_running_loop().create_future()
        self._completion.add_done_callback(
            lambda future: future.exception() if not future.cancelled() else None)
        self._cancel_frame_task: asyncio.Task | None = None
        self._terminate_task: asyncio.Task | None = None
        self._output_overflow: RuntimeError | None = None
        self._pump_task = asyncio.create_task(self._pump(reader))

    def _finish(self, *, returncode: int | None = None, error: Exception | None = None) -> None:
        if self._completion.done():
            return
        if returncode is not None:
            self.returncode = returncode
        if error is None:
            error = self._output_overflow
        if error is None:
            self._completion.set_result(returncode)
        else:
            self._completion.set_exception(error)
        self.stdout.feed_eof()

    async def _pump(self, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                response = await _read_message(reader)
                if response is None:
                    raise RuntimeError("Wi-Fi scan guard disconnected before cleanup acknowledgement")
                if "output" in response:
                    if set(response) != {"output"} or not isinstance(response["output"], str):
                        raise _protocol_error("invalid output response")
                    data = response["output"].encode("utf-8")
                    if self._output_overflow is None:
                        # This reader has no transport to enforce its normal buffer limit.
                        if len(self.stdout._buffer) + len(data) > _MAX_OUTPUT_BUFFER:
                            self._output_overflow = RuntimeError(
                                "Wi-Fi scan guard output buffer exceeded; stream cancellation requested")
                            self._request_cancel_frame()
                        else:
                            self.stdout.feed_data(data)
                    continue
                if "returncode" in response:
                    code = response["returncode"]
                    if set(response) != {"returncode"} or isinstance(code, bool) or not isinstance(code, int):
                        raise _protocol_error("invalid terminal response")
                    self._finish(returncode=code)
                    return
                if "error" in response:
                    raise _helper_error(response)
                raise _protocol_error("unexpected response")
        except asyncio.CancelledError:
            self._finish(error=RuntimeError("Wi-Fi scan guard response pump stopped unexpectedly"))
            raise
        except Exception as error:
            failure = error if isinstance(error, RuntimeError) else RuntimeError(
                f"Wi-Fi scan guard response failed: {error}")
            self._finish(error=failure)
        finally:
            if not self._completion.done():
                self._finish(error=RuntimeError("Wi-Fi scan guard response pump stopped before cleanup acknowledgement"))
            self._writer.close()

    async def wait(self) -> int:
        return await asyncio.shield(self._completion)

    def _request_cancel_frame(self) -> None:
        if self._completion.done() or self._cancel_frame_task is not None:
            return
        self._cancel_frame_task = asyncio.create_task(self._send_cancel_frame())

    async def _send_cancel_frame(self) -> None:
        if self._completion.done():
            return
        try:
            if self._writer.is_closing():
                raise ConnectionError("Wi-Fi scan guard connection is closed")
            self._writer.write(_encode_message({"cancel": True}))
            await self._writer.drain()
        except (ConnectionError, OSError, RuntimeError):
            self._writer.close()

    async def _send_cancel(self) -> int:
        self._request_cancel_frame()
        if self._cancel_frame_task is not None:
            await self._cancel_frame_task
        return await self.wait()

    async def terminate(self) -> int:
        if self._completion.done():
            return await self.wait()
        if self._terminate_task is None:
            self._terminate_task = asyncio.create_task(self._send_cancel())
        return await _await_cleanup(self._terminate_task)


async def _cancel_launch_session(reader: asyncio.StreamReader,
                                writer: asyncio.StreamWriter) -> None:
    send_error = None
    try:
        writer.write(_encode_message({"cancel": True}))
        await writer.drain()
    except (ConnectionError, OSError, RuntimeError) as error:
        send_error = error

    while True:
        response = await _read_message(reader)
        if response is None:
            if send_error is not None:
                raise RuntimeError("Launch cancellation disconnected before cleanup acknowledgement") from send_error
            raise RuntimeError("Wi-Fi scan guard disconnected before launch cleanup acknowledgement")
        if "output" in response:
            if set(response) != {"output"} or not isinstance(response["output"], str):
                raise _protocol_error("invalid output response during launch cancellation")
            continue
        if "pid" in response:
            pid = response["pid"]
            if set(response) != {"pid"} or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                raise _protocol_error("invalid process id during launch cancellation")
            continue
        if "returncode" in response:
            code = response["returncode"]
            if set(response) != {"returncode"} or isinstance(code, bool) or not isinstance(code, int):
                raise _protocol_error("invalid cleanup response during launch cancellation")
            return
        if "error" in response:
            raise _helper_error(response)
        raise _protocol_error("unexpected response during launch cancellation")


async def start_stream(program: str, *args: str,
                       startup_timeout: float = _DEFAULT_STARTUP_TIMEOUT) -> ManagedProcess:
    if not isinstance(program, str) or not program:
        raise ValueError("program must be a non-empty string")
    if any(not isinstance(argument, str) for argument in args):
        raise TypeError("stream arguments must be strings")
    if (isinstance(startup_timeout, bool) or not isinstance(startup_timeout, (int, float))
            or not math.isfinite(startup_timeout) or startup_timeout <= 0):
        raise ValueError("startup_timeout must be a positive finite number")

    env = os.environ.copy()
    env.pop("LD_LIBRARY_PATH", None)
    argv = [program, *args]
    steam_app_id = env.get("SteamAppId", "0")
    if steam_app_id not in ("", "0"):
        try:
            app_id = int(steam_app_id)
        except ValueError as error:
            raise ValueError("SteamAppId must be a positive 32-bit app ID") from error
        if not 0 < app_id <= 0xFFFFFFFF:
            raise ValueError("SteamAppId must be a positive 32-bit app ID")
        steam_root = Path(env.get("STEAM_COMPAT_CLIENT_INSTALL_PATH") or Path.home() / ".steam/root")
        reaper = steam_root / "steamrt64/reaper"
        if not os.access(reaper, os.X_OK):
            raise RuntimeError("Steam launch supervisor is unavailable; verify the SteamRT3 client installation")
        # Gamescope derives the app ID from Steam's reaper ancestry, not the environment.
        argv = [str(reaper), "SteamLaunch", f"AppId={app_id}", "--", *argv]
    request = _encode_message({
        "argv": argv,
        "env": env,
        "startup_timeout": startup_timeout,
    })
    timeout = float(startup_timeout)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    writer = None
    handed_off = False
    request_sent = False
    try:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(SOCKET_PATH, limit=_MAX_FRAME_SIZE),
                timeout=timeout)
        except (FileNotFoundError, ConnectionRefusedError) as error:
            installer = quote(str(Path(__file__).resolve().parents[2] / "install-wifi-scan.py"))
            raise RuntimeError(
                f'Wi-Fi scan guard is unavailable; install it with: sudo python3 {installer} --user "$USER"') from error

        writer.write(request)
        request_sent = True
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise asyncio.TimeoutError
        await asyncio.wait_for(writer.drain(), timeout=remaining)

        remaining = deadline - loop.time()
        if remaining <= 0:
            raise asyncio.TimeoutError
        response = await asyncio.wait_for(_read_message(reader), timeout=remaining)
        if response is None:
            raise RuntimeError("Wi-Fi scan guard disconnected before launch acknowledgement")
        if "error" in response:
            raise _helper_error(response)
        if set(response) != {"pid"}:
            raise _protocol_error("expected launch acknowledgement")
        pid = response["pid"]
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise _protocol_error("invalid process id")

        process = ManagedProcess(pid, reader, writer)
        handed_off = True
        return process
    except asyncio.CancelledError:
        if writer is not None and request_sent:
            cleanup = asyncio.create_task(_cancel_launch_session(reader, writer))
            await _await_cleanup(cleanup)
        raise

    except asyncio.TimeoutError as error:
        if writer is not None and request_sent:
            cleanup = asyncio.create_task(_cancel_launch_session(reader, writer))
            await _await_cleanup(cleanup)
        raise RuntimeError("Timed out waiting for Wi-Fi scan guard launch acknowledgement") from error
    finally:
        if writer is not None and not handed_off:
            writer.close()


async def _cancel_all_session() -> None:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(SOCKET_PATH, limit=_MAX_FRAME_SIZE),
            timeout=_CANCEL_CONNECT_TIMEOUT)
    except (FileNotFoundError, ConnectionRefusedError):
        return

    try:
        writer.write(_encode_message({"cancel_all": True}))
        await writer.drain()
        response = await _read_message(reader)
        if response is None:
            raise RuntimeError("Wi-Fi scan guard disconnected before cancel_all acknowledgement")
        if "error" in response:
            raise _helper_error(response)
        code = response.get("returncode")
        if (set(response) != {"returncode"} or isinstance(code, bool)
                or not isinstance(code, int) or code != 0):
            raise _protocol_error("cancel_all did not complete successfully")
    finally:
        await _close_writer(writer)


async def cancel_all() -> None:
    task = asyncio.create_task(_cancel_all_session())
    await _await_cleanup(task)


def request_cancel_all() -> None:
    # Finish the handoff before Decky tears down the plugin's event loop.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(1.0)
        try:
            connection.connect(SOCKET_PATH)
        except (FileNotFoundError, ConnectionRefusedError):
            return
        connection.sendall(_encode_message({"cancel_all": True}))
