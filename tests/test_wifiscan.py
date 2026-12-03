import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lib.moonlightproxy import MoonlightProxy
from lib.wifiscan import _MAX_OUTPUT_BUFFER, cancel_all, request_cancel_all, start_stream


class WifiScanClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        steam_env = patch.dict(os.environ, {"SteamAppId": "0"})
        steam_env.start()
        self.addCleanup(steam_env.stop)
        self.directory = tempfile.TemporaryDirectory()
        self.socket_path = os.path.join(self.directory.name, "scan.sock")
        self.socket_patch = patch("lib.wifiscan.SOCKET_PATH", self.socket_path)
        self.socket_patch.start()
        self.server = None
        self.writers = set()
        self.handler_tasks = set()
        self.server_errors = []

    async def asyncTearDown(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
        for writer in self.writers:
            writer.close()
        for task in tuple(self.handler_tasks):
            if not task.done():
                task.cancel()
        await asyncio.gather(*tuple(self.handler_tasks), return_exceptions=True)
        self.socket_patch.stop()
        self.directory.cleanup()
        self.assertEqual(self.server_errors, [])

    async def serve(self, handler):
        async def accept(reader, writer):
            self.writers.add(writer)
            task = asyncio.current_task()
            self.handler_tasks.add(task)
            try:
                await handler(reader, writer)
            except asyncio.CancelledError:
                raise
            except (ConnectionError, OSError):
                pass
            except BaseException as error:
                self.server_errors.append(error)
            finally:
                self.writers.discard(writer)
                self.handler_tasks.discard(task)
                writer.close()

        self.server = await asyncio.start_unix_server(accept, path=self.socket_path)

    @staticmethod
    async def read_message(reader):
        line = await reader.readline()
        return json.loads(line) if line else None

    @staticmethod
    async def send_message(writer, message):
        writer.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        await writer.drain()

    async def test_launch_relays_output_and_normal_exit(self):
        requests = []

        async def helper(reader, writer):
            requests.append(await self.read_message(reader))
            await self.send_message(writer, {"pid": 7123})
            await self.send_message(writer, {"output": "stream output\n"})
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        with patch.dict(os.environ, {"DISPLAY": ":9", "LD_LIBRARY_PATH": "/bad/library"}):
            process = await start_stream("/usr/bin/moonlight", "stream", "host",
                                         startup_timeout=3.5)

        self.assertEqual(requests[0]["argv"], ["/usr/bin/moonlight", "stream", "host"])
        self.assertEqual(requests[0]["startup_timeout"], 3.5)
        self.assertEqual(requests[0]["env"]["DISPLAY"], ":9")
        self.assertNotIn("LD_LIBRARY_PATH", requests[0]["env"])
        self.assertEqual(process.pid, 7123)
        self.assertEqual(await process.wait(), 0)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(await process.stdout.readline(), b"stream output\n")
        self.assertEqual(await process.stdout.read(), b"")

    async def test_steam_launch_keeps_its_reaper_identity_for_gamescope(self):
        requests = []

        async def helper(reader, writer):
            requests.append(await self.read_message(reader))
            await self.send_message(writer, {"pid": 7130})
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        home = Path(self.directory.name)
        for explicit_root in (False, True):
            steam_root = home / "client" if explicit_root else home / ".steam/root"
            reaper = steam_root / "steamrt64/reaper"
            reaper.parent.mkdir(parents=True)
            reaper.touch()
            reaper.chmod(0o755)
            with patch("lib.wifiscan.Path.home", return_value=home), patch.dict(os.environ, {
                "SteamAppId": "2364378598",
                "STEAM_COMPAT_CLIENT_INSTALL_PATH": str(steam_root) if explicit_root else ""
            }):
                process = await start_stream("/usr/bin/flatpak", "run", "moonlight", startup_timeout=1)
                self.assertEqual(await process.wait(), 0)
            self.assertEqual(requests[-1]["argv"], [str(reaper), "SteamLaunch", "AppId=2364378598",
                                                   "--", "/usr/bin/flatpak", "run", "moonlight"])

    async def test_missing_steam_reaper_aborts_instead_of_launching_an_unowned_window(self):
        with patch.dict(os.environ, {"SteamAppId": "123", "STEAM_COMPAT_CLIENT_INSTALL_PATH": self.directory.name}):
            with self.assertRaisesRegex(RuntimeError, "Steam launch supervisor is unavailable"):
                await start_stream("moonlight", startup_timeout=1)

    async def test_invalid_steam_identity_is_rejected_before_launch(self):
        for app_id in ("-1", "4294967296", "not-an-app-id"):
            with self.subTest(app_id=app_id), patch.dict(os.environ, {"SteamAppId": app_id}):
                with self.assertRaisesRegex(ValueError, "positive 32-bit app ID"):
                    await start_stream("moonlight", startup_timeout=1)

    async def test_output_is_relayed_before_wait_is_started(self):
        output_sent = asyncio.Event()
        finish = asyncio.Event()

        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7124})
            await self.send_message(writer, {"output": "early output\n"})
            output_sent.set()
            await finish.wait()
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        await asyncio.wait_for(output_sent.wait(), 1)
        self.assertIsNone(process.returncode)
        self.assertEqual(await asyncio.wait_for(process.stdout.readline(), 1), b"early output\n")
        finish.set()
        self.assertEqual(await process.wait(), 0)

    async def test_helper_error_after_launch_is_propagated(self):
        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7125})
            await self.send_message(writer, {"error": "network state restore failed"})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        with self.assertRaisesRegex(RuntimeError, "network state restore failed"):
            await process.wait()
        self.assertIsNone(process.returncode)
        self.assertEqual(await process.stdout.read(), b"")

    async def test_start_failure_is_reported_and_connection_is_closed(self):
        client_closed = asyncio.Event()

        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"error": "could not pause scans"})
            if await reader.read() == b"":
                client_closed.set()

        await self.serve(helper)
        with self.assertRaisesRegex(RuntimeError, "could not pause scans"):
            await start_stream("moonlight", startup_timeout=2)
        await asyncio.wait_for(client_closed.wait(), 1)

    async def test_unexpected_eof_is_not_success(self):
        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7126})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        with self.assertRaisesRegex(RuntimeError, "before cleanup acknowledgement"):
            await process.wait()
        self.assertEqual(await process.stdout.read(), b"")

    async def test_terminate_waits_for_helper_cleanup_acknowledgement(self):
        cancel_received = asyncio.Event()
        allow_ack = asyncio.Event()
        cancel_requests = []

        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7127})
            cancel_requests.append(await self.read_message(reader))
            cancel_received.set()
            await allow_ack.wait()
            await self.send_message(writer, {"returncode": -15})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        termination = asyncio.create_task(process.terminate())
        await asyncio.wait_for(cancel_received.wait(), 1)
        self.assertEqual(cancel_requests, [{"cancel": True}])
        self.assertFalse(termination.done())
        allow_ack.set()
        self.assertEqual(await asyncio.wait_for(termination, 1), -15)

    async def test_cancelled_termination_still_waits_for_cleanup_ack(self):
        cancel_received = asyncio.Event()
        allow_ack = asyncio.Event()

        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7128})
            self.assertEqual(await self.read_message(reader), {"cancel": True})
            cancel_received.set()
            await allow_ack.wait()
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        termination = asyncio.create_task(process.terminate())
        await asyncio.wait_for(cancel_received.wait(), 1)
        termination.cancel()
        await asyncio.sleep(0)
        self.assertFalse(termination.done())
        allow_ack.set()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(termination, 1)
        self.assertEqual(process.returncode, 0)

    async def test_waiters_share_completion_and_one_can_be_cancelled(self):
        allow_exit = asyncio.Event()

        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7129})
            await allow_exit.wait()
            await self.send_message(writer, {"returncode": 7})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        cancelled_waiter = asyncio.create_task(process.wait())
        remaining_waiter = asyncio.create_task(process.wait())
        await asyncio.sleep(0)
        cancelled_waiter.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await cancelled_waiter
        self.assertFalse(remaining_waiter.done())
        allow_exit.set()
        self.assertEqual(await remaining_waiter, 7)
        self.assertEqual(await process.wait(), 7)

    async def test_multiple_terminate_callers_share_single_cancel(self):
        allow_ack = asyncio.Event()
        cancel_requests = []
        cancel_received = asyncio.Event()

        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7130})
            cancel_requests.append(await self.read_message(reader))
            cancel_received.set()
            await allow_ack.wait()
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        first = asyncio.create_task(process.terminate())
        second = asyncio.create_task(process.terminate())
        await asyncio.wait_for(cancel_received.wait(), 1)
        self.assertEqual(cancel_requests, [{"cancel": True}])
        allow_ack.set()
        self.assertEqual(await asyncio.gather(first, second), [0, 0])

    async def test_start_cancellation_waits_for_cleanup_ack_and_drains_intermediate_frames(self):
        request_received = asyncio.Event()
        cancel_received = asyncio.Event()
        allow_ack = asyncio.Event()
        cancel_requests = []

        async def helper(reader, writer):
            await self.read_message(reader)
            request_received.set()
            cancel_requests.append(await self.read_message(reader))
            await self.send_message(writer, {"pid": 7131})
            await self.send_message(writer, {"output": "cleanup in progress\n"})
            cancel_received.set()
            await allow_ack.wait()
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        launch = asyncio.create_task(start_stream("moonlight", startup_timeout=10))
        await asyncio.wait_for(request_received.wait(), 1)
        launch.cancel()
        await asyncio.wait_for(cancel_received.wait(), 1)
        self.assertEqual(cancel_requests, [{"cancel": True}])
        self.assertFalse(launch.done())
        allow_ack.set()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(launch, 1)

    async def test_output_buffer_overflow_cancels_and_waits_for_cleanup(self):
        cancel_received = asyncio.Event()
        allow_ack = asyncio.Event()
        chunk = "x" * (_MAX_OUTPUT_BUFFER // 2 + 1)

        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7132})
            await self.send_message(writer, {"output": chunk})
            await self.send_message(writer, {"output": chunk})
            self.assertEqual(await self.read_message(reader), {"cancel": True})
            cancel_received.set()
            await self.send_message(writer, {"output": "discard after overflow\n"})
            await allow_ack.wait()
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        waiting = asyncio.create_task(process.wait())
        try:
            await asyncio.wait_for(cancel_received.wait(), 1)
            self.assertFalse(waiting.done())
            allow_ack.set()
            with self.assertRaisesRegex(RuntimeError, "output buffer exceeded"):
                await asyncio.wait_for(waiting, 1)
            self.assertEqual(process.returncode, 0)
        finally:
            allow_ack.set()
            if not waiting.done():
                termination = asyncio.create_task(process.terminate())
                await asyncio.wait_for(asyncio.gather(termination, return_exceptions=True), 1)
                await asyncio.gather(waiting, return_exceptions=True)

    async def test_log_writer_failure_terminates_managed_child(self):
        log_failed = asyncio.Event()
        cancel_received = asyncio.Event()
        allow_ack = asyncio.Event()

        class FullLog:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def write(self, _):
                log_failed.set()
                raise OSError("disk full")

        async def helper(reader, writer):
            await self.read_message(reader)
            await self.send_message(writer, {"pid": 7133})
            await self.send_message(writer, {"output": "line to log\n"})
            self.assertEqual(await self.read_message(reader), {"cancel": True})
            cancel_received.set()
            await allow_ack.wait()
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        process = await start_stream("moonlight", startup_timeout=2)
        proxy = MoonlightProxy("unused")
        proxy.process = process
        waiting = None
        with patch("builtins.open", return_value=FullLog()):
            waiting = asyncio.create_task(proxy.wait())
            try:
                await asyncio.wait_for(log_failed.wait(), 1)
                await asyncio.wait_for(cancel_received.wait(), 1)
                self.assertFalse(waiting.done())
                allow_ack.set()
                with self.assertRaisesRegex(OSError, "disk full"):
                    await asyncio.wait_for(waiting, 1)
            finally:
                allow_ack.set()
                if not waiting.done():
                    termination = asyncio.create_task(process.terminate())
                    await asyncio.wait_for(asyncio.gather(termination, return_exceptions=True), 1)
                    await asyncio.gather(waiting, return_exceptions=True)
        await proxy.terminate()

    async def test_launch_acknowledgement_timeout_waits_for_restoration(self):
        cancel_received = asyncio.Event()
        allow_ack = asyncio.Event()

        async def helper(reader, writer):
            await self.read_message(reader)
            self.assertEqual(await self.read_message(reader), {"cancel": True})
            cancel_received.set()
            await allow_ack.wait()
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        launch = asyncio.create_task(start_stream("moonlight", startup_timeout=0.02))
        await asyncio.wait_for(cancel_received.wait(), 1)
        self.assertFalse(launch.done())
        allow_ack.set()
        with self.assertRaisesRegex(RuntimeError, "Timed out"):
            await asyncio.wait_for(launch, 1)

    async def test_missing_helper_is_actionable(self):
        with self.assertRaisesRegex(RuntimeError, r'sudo python3 .*install-wifi-scan\.py --user'):
            await start_stream("moonlight", startup_timeout=1)

    async def test_cancel_all_waits_for_final_ack(self):
        request_received = asyncio.Event()
        allow_ack = asyncio.Event()
        requests = []

        async def helper(reader, writer):
            requests.append(await self.read_message(reader))
            request_received.set()
            await allow_ack.wait()
            await self.send_message(writer, {"returncode": 0})

        await self.serve(helper)
        cancellation = asyncio.create_task(cancel_all())
        await asyncio.wait_for(request_received.wait(), 1)
        self.assertEqual(requests, [{"cancel_all": True}])
        self.assertFalse(cancellation.done())
        allow_ack.set()
        await asyncio.wait_for(cancellation, 1)

    async def test_unload_handoff_survives_the_callers_connection_closing(self):
        received_after_disconnect = asyncio.Event()

        async def helper(reader, writer):
            request = await self.read_message(reader)
            self.assertEqual(await reader.read(), b"")
            self.assertEqual(request, {"cancel_all": True})
            received_after_disconnect.set()

        await self.serve(helper)
        request_cancel_all()
        await asyncio.wait_for(received_after_disconnect.wait(), 1)

    async def test_cancel_all_is_idempotent_without_helper(self):
        await cancel_all()


if __name__ == "__main__":
    unittest.main()
