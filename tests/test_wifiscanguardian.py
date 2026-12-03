import asyncio
import importlib.util
import json
import os
import pwd
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "defaults" / "python" / "lib"))
import wifiscanguardian as guardian


INSTALLER_PATH = ROOT / "defaults" / "install-wifi-scan.py"
_spec = importlib.util.spec_from_file_location("wifi_scan_installer", INSTALLER_PATH)
installer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(installer)


OWNER = ":1.42"
INTERFACE = "/fi/w1/wpa_supplicant1/Interfaces/0"
NETWORK = INTERFACE + "/Networks/0"
ORIGINAL = "simple:30:-65:300"


def encoded(value):
    return json.dumps(value)


def current_account(home=None):
    entry = pwd.getpwuid(os.getuid())
    return guardian.UserAccount(
        entry.pw_name, entry.pw_uid, entry.pw_gid,
        home or entry.pw_dir,
        tuple(sorted(set(os.getgrouplist(entry.pw_name, entry.pw_gid)))),
    )


class FakeBus:
    def __init__(self, value=ORIGINAL, *, present=True, global_value=""):
        self.owner_id = OWNER
        self.current = {INTERFACE: NETWORK}
        self.members = {INTERFACE: [NETWORK]}
        self.properties = {NETWORK: {"bgscan": encoded(value)} if present else {}}
        self.identities = {NETWORK: {"ssid": "vibedeck-test-network", "key_mgmt": "WPA-PSK"}}
        self.globals = {INTERFACE: encoded(global_value)}
        self.set_calls = []
        self.fail_before = set()
        self.fail_after = set()
        self.fail_reads = False
        self.owner_gate = None
        self.owner_started = asyncio.Event()
        self.signal_queue = asyncio.Queue()

    async def monitor_signals(self, ready):
        ready.set()
        while True:
            event = await self.signal_queue.get()
            if event is None:
                return
            yield event

    def emit_signal(self, event):
        self.signal_queue.put_nowait(event)

    async def owner(self):
        if self.owner_gate is not None:
            self.owner_started.set()
            await self.owner_gate.wait()
        if self.fail_reads:
            raise guardian.GuardianError("fake bus unavailable")
        return self.owner_id

    async def interfaces(self, owner):
        if self.fail_reads:
            raise guardian.GuardianError("fake bus unavailable")
        if owner != self.owner_id:
            return []
        return list(self.current)

    async def current_network(self, owner, interface):
        if self.fail_reads:
            raise guardian.GuardianError("fake bus unavailable")
        return self.current[interface]

    async def networks(self, owner, interface):
        if self.fail_reads:
            raise guardian.GuardianError("fake bus unavailable")
        return list(self.members.get(interface, []))

    async def network_properties(self, owner, network):
        if self.fail_reads:
            raise guardian.GuardianError("fake bus unavailable")
        return dict(self.properties.get(network, {}))

    async def network_snapshot(self, owner, network):
        properties = await self.network_properties(owner, network)
        fingerprint = guardian.network_identity_fingerprint(self.identities[network])
        return properties, fingerprint

    async def network_fingerprint(self, owner, network):
        if self.fail_reads:
            raise guardian.GuardianError("fake bus unavailable")
        return guardian.network_identity_fingerprint(self.identities[network])

    async def global_bgscan(self, owner, interface):
        if self.fail_reads:
            raise guardian.GuardianError("fake bus unavailable")
        return self.globals[interface]

    async def set_bgscan(self, owner, network, value):
        key = (network, value)
        self.set_calls.append(key)
        if key in self.fail_before:
            raise guardian.GuardianError("fake setter failed before write")
        self.properties.setdefault(network, {})["bgscan"] = encoded(value)
        if key in self.fail_after:
            self.fail_after.remove(key)
            raise guardian.GuardianError("fake setter failed after write")

    def add_network(self, interface, network, value=ORIGINAL, *, present=True,
                    global_value="", identity=None):
        self.current[interface] = network
        self.members[interface] = [network]
        self.properties[network] = {"bgscan": encoded(value)} if present else {}
        self.identities[network] = identity or {
            "ssid": f"vibedeck-test-{network}", "key_mgmt": "WPA-PSK",
        }
        self.globals[interface] = encoded(global_value)


class ScanGuardianTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.state_dir = tempfile.TemporaryDirectory(prefix="wifi-guardian-state-")
        self.state_path = Path(self.state_dir.name) / "state.json"
        self.test_account = current_account(self.state_dir.name)
        self.assertEqual(self.test_account.uid, os.getuid())
        self.assertEqual(self.test_account.gid, os.getgid())
        self.bus = FakeBus()
        self.guardian = guardian.ScanGuardian(self.bus, self.state_path, coverage_interval=0.01)
        real_create = asyncio.create_subprocess_exec

        async def create_without_privilege_switch(*argv, **kwargs):
            if any(key in kwargs for key in ("user", "group", "extra_groups")):
                self.assertEqual(kwargs.get("user"), self.test_account.uid)
                self.assertEqual(kwargs.get("group"), self.test_account.gid)
                self.assertEqual(tuple(kwargs.get("extra_groups", ())), self.test_account.groups)
                kwargs.pop("user")
                kwargs.pop("group")
                kwargs.pop("extra_groups")
            return await real_create(*argv, **kwargs)

        self._spawn_patch = mock.patch.object(
            guardian.asyncio, "create_subprocess_exec", new=create_without_privilege_switch
        )
        self._spawn_patch.start()
        self.addCleanup(self._spawn_patch.stop)

    async def asyncTearDown(self):
        await self._release_all_for_test()
        await self.guardian.close()
        self.state_dir.cleanup()

    async def _close_writer(self, writer):
        if not writer.is_closing():
            writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass

    async def _cleanup_session(self, session, task, client_writer):
        await self._close_writer(client_writer)
        if not task.done():
            session.request_cancel("test cleanup")
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), 5)
        await session.guardian.close()

    async def _cleanup_gated_session(self, bus, session, task, client_writer, server_writer):
        bus.owner_gate.set()
        await self._close_writer(client_writer)
        if not task.done():
            session.request_cancel("test cleanup")
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), 3)
        await self._close_writer(server_writer)
        await session.guardian.close()

    async def _cleanup_cancel_all(self, sessions, task, client_writer, server_writer):
        for session in sessions:
            if not session.finished.done():
                session.finished.set_result(None)
        await self._close_writer(client_writer)
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), 3)
        await self._close_writer(server_writer)

    async def test_config_quoted_bgscan_is_decoded_without_losing_value(self):
        self.assertEqual(guardian.decode_bgscan_value(encoded(ORIGINAL)), ORIGINAL)
        self.assertEqual(guardian.decode_bgscan_value('"simple\\x3a30\\x3a-65\\x3a300"'), ORIGINAL)
        self.assertEqual(guardian.decode_bgscan_value('""'), "")
        with self.assertRaises(guardian.UnsafeBgscanValue):
            guardian.decode_bgscan_value('"not\\qroundtrippable"')

        expected = {"bgscan": {"type": "s", "data": encoded(ORIGINAL)}}
        self.assertEqual(guardian.Busctl._dictionary(["bgscan", expected["bgscan"]]), expected)
        self.assertEqual(guardian.Busctl._dictionary([["bgscan", expected["bgscan"]]]), expected)


    async def test_busctl_method_results_unwrap_argument_arrays_only(self):
        bus = guardian.Busctl()
        bus._run = mock.AsyncMock(side_effect=(
            '{"type":"b","data":[true]}',
            '{"type":"s","data":[":1.42"]}',
            json.dumps({"type": "s", "data": encoded(ORIGINAL)}),
        ))
        self.assertEqual(await bus.owner(), OWNER)
        self.assertEqual(
            await bus._property(OWNER, INTERFACE, guardian.INTERFACE_INTERFACE, "Bgscan", "s"),
            encoded(ORIGINAL),
        )

        bus._run = mock.AsyncMock(return_value='{"type":"b","data":[false]}')
        self.assertIsNone(await bus.owner())
        self.assertEqual(bus._run.await_count, 1)

    async def test_pause_and_exactly_restore_original_runtime_value(self):
        lease = await self.guardian.acquire()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(""))
        state = self.state_path.stat()
        self.assertEqual(state.st_mode & 0o777, 0o600)
        self.assertEqual(state.st_uid, os.geteuid())
        await lease.release()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        self.assertFalse(self.state_path.exists())

    async def test_initially_empty_value_is_left_empty_without_mutation(self):
        self.bus.properties[NETWORK]["bgscan"] = encoded("")
        first = await self.guardian.acquire()
        second = await self.guardian.acquire()
        await first.release()
        await first.release()
        self.assertEqual(self.bus.set_calls, [])
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(""))
        await second.release()
        self.assertEqual(self.bus.set_calls, [])

    async def test_missing_value_with_empty_global_default_is_preserved(self):
        self.bus.properties[NETWORK] = {}
        self.bus.globals[INTERFACE] = encoded("")
        lease = await self.guardian.acquire()
        self.assertNotIn("bgscan", self.bus.properties[NETWORK])
        self.assertEqual(self.bus.set_calls, [])
        await lease.release()
        self.assertNotIn("bgscan", self.bus.properties[NETWORK])

    async def test_no_active_wifi_allows_ethernet_without_scan_mutation(self):
        self.bus.owner_id = None
        lease = await self.guardian.acquire()
        await lease.release()
        self.bus.owner_id = OWNER
        self.bus.current[INTERFACE] = "/"
        lease = await self.guardian.acquire()
        await lease.release()
        self.assertEqual(self.bus.set_calls, [])
        self.assertFalse(self.state_path.exists())

    async def test_missing_value_with_nonempty_global_default_fails_preflight(self):
        self.bus.properties[NETWORK] = {}
        self.bus.globals[INTERFACE] = encoded(ORIGINAL)
        with self.assertRaisesRegex(guardian.GuardianError, "cannot be restored exactly"):
            await self.guardian.acquire()
        self.assertEqual(self.bus.set_calls, [])
        self.assertFalse(self.state_path.exists())

    async def test_ambiguous_second_write_rolls_back_every_intended_network(self):
        second_interface = "/fi/w1/wpa_supplicant1/Interfaces/1"
        second_network = second_interface + "/Networks/0"
        self.bus.add_network(second_interface, second_network, "exponential:5:10")
        second_original = encoded("exponential:5:10")
        self.bus.fail_after.add((second_network, ""))
        with self.assertRaises(guardian.GuardianError):
            await self.guardian.acquire()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        self.assertEqual(self.bus.properties[second_network]["bgscan"], second_original)
        self.assertFalse(self.state_path.exists())

    async def test_overlapping_leases_restore_only_on_last_release(self):
        first = await self.guardian.acquire()
        second = await self.guardian.acquire()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(""))
        await first.release()
        await first.release()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(""))
        self.assertEqual(self.bus.set_calls, [(NETWORK, "")])
        await second.release()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        self.assertEqual(self.bus.set_calls, [(NETWORK, ""), (NETWORK, ORIGINAL)])

    async def test_unresolved_restore_keeps_journal_and_blocks_new_acquire(self):
        lease = await self.guardian.acquire()
        self.bus.fail_before.add((NETWORK, ORIGINAL))
        with self.assertRaises(guardian.GuardianError):
            await lease.release()
        self.assertTrue(self.state_path.exists())
        with self.assertRaises(guardian.GuardianError):
            await self.guardian.acquire()
        self.bus.fail_before.clear()
        await self.guardian.recover()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        self.assertFalse(self.state_path.exists())

    async def test_coverage_change_requests_fail_closed_session_cancellation(self):
        class Probe:
            def __init__(self):
                self.event = asyncio.Event()
                self.reason = None

            def request_cancel(self, reason, is_error=False):
                self.reason = reason
                self.event.set()

        probe = Probe()
        lease = await self.guardian.acquire(probe)
        self.bus.current[INTERFACE] = "/fi/w1/wpa_supplicant1/Networks/replacement"
        await asyncio.wait_for(probe.event.wait(), 1)
        self.assertIn("connection changed", probe.reason)
        await lease.release()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))

    async def test_monitor_failure_drains_leases_before_monitor_restart(self):
        class Probe:
            def __init__(self):
                self.event = asyncio.Event()

            def request_cancel(self, _reason, is_error=False):
                self.event.set()

        first_probe, second_probe = Probe(), Probe()
        first = await self.guardian.acquire(first_probe)
        second = await self.guardian.acquire(second_probe)
        self.bus.fail_reads = True
        await asyncio.wait_for(first_probe.event.wait(), 1)
        await asyncio.wait_for(second_probe.event.wait(), 1)
        self.assertTrue(self.guardian._draining)
        with self.assertRaisesRegex(guardian.GuardianError, "draining"):
            await self.guardian.acquire()

        self.bus.fail_reads = False
        await first.release()
        with self.assertRaisesRegex(guardian.GuardianError, "draining"):
            await self.guardian.acquire()
        await second.release()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))

        restarted = await self.guardian.acquire()
        self.assertFalse(self.guardian._draining)
        await restarted.release()

    async def test_busctl_monitor_decodes_network_and_owner_signals(self):
        removed = {
            "type": "signal", "sender": OWNER, "path": INTERFACE,
            "interface": guardian.INTERFACE_INTERFACE, "member": "NetworkRemoved",
            "payload": {"type": "o", "data": [NETWORK]},
        }
        self.assertEqual(
            guardian.Busctl.parse_monitor_signal(json.dumps(removed)),
            ("NetworkRemoved", OWNER, NETWORK),
        )
        owner_lost = {
            "type": "signal", "sender": guardian.DBUS_SERVICE, "path": guardian.DBUS_PATH,
            "interface": guardian.DBUS_INTERFACE, "member": "NameOwnerChanged",
            "payload": {"type": "sss", "data": [guardian.BUS_NAME, OWNER, ""]},
        }
        self.assertEqual(
            guardian.Busctl.parse_monitor_signal(json.dumps(owner_lost)),
            ("NameOwnerChanged", OWNER, ""),
        )

    async def test_network_removal_invalidation_survives_helper_recovery(self):
        class Probe:
            def __init__(self):
                self.event = asyncio.Event()

            def request_cancel(self, _reason, is_error=False):
                self.event.set()

        probe = Probe()
        lease = await self.guardian.acquire(probe)
        original_generation = self.guardian.store.read()[0]["generation"]
        self.bus.emit_signal(("NetworkRemoved", OWNER, NETWORK))
        await asyncio.wait_for(probe.event.wait(), 1)
        journal = self.guardian.store.read()
        self.assertTrue(journal[0]["invalidated"])
        self.assertGreater(journal[0]["generation"], original_generation)

        self.bus.properties[NETWORK] = {"bgscan": encoded("")}
        recovery = guardian.ScanGuardian(self.bus, self.state_path)
        self.addAsyncCleanup(recovery.close)
        await recovery.recover()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(""))
        self.assertEqual(self.bus.set_calls, [(NETWORK, "")])
        self.assertFalse(self.state_path.exists())
        await lease.release()

    async def test_recovery_rejects_reused_path_with_different_identity(self):
        lease = await self.guardian.acquire()
        self.bus.properties[NETWORK] = {"bgscan": encoded("")}
        self.bus.identities[NETWORK] = {"ssid": "replacement-network", "key_mgmt": "WPA-PSK"}

        recovery = guardian.ScanGuardian(self.bus, self.state_path)
        self.addAsyncCleanup(recovery.close)
        await recovery.recover()
        self.assertEqual(self.bus.properties[NETWORK]["bgscan"], encoded(""))
        self.assertEqual(self.bus.set_calls, [(NETWORK, "")])
        self.assertFalse(self.state_path.exists())
        await lease.release()

    async def test_child_runs_as_configured_user_in_its_own_process_group(self):
        account = self.test_account
        code = (
            "import os; print(f'{os.getuid()}:{os.getgid()}:{os.getsid(0)}:{os.getpid()}:'"
            "+os.environ.get('LD_LIBRARY_PATH', ''))"
        )
        process = await guardian.spawn_user_process(
            [sys.executable, "-c", code], {"LD_LIBRARY_PATH": "/tmp/untrusted"}, account
        )
        output, _ = await asyncio.wait_for(process.communicate(), 5)
        uid, gid, sid, pid, ld_path = output.decode().strip().split(":")
        self.assertEqual(int(uid), os.getuid())
        self.assertEqual(int(gid), os.getgid())
        self.assertEqual(int(uid), account.uid)
        self.assertEqual(int(gid), account.gid)
        self.assertEqual(sid, pid)
        self.assertEqual(int(pid), process.pid)
        self.assertEqual(ld_path, "")

    async def test_host_child_reaches_session_sockets_with_runtime_and_custom_addresses(self):
        runtime = Path(self.state_dir.name) / "runtime"
        (runtime / "pulse").mkdir(parents=True)
        reached = []

        async def session_socket(reader, writer):
            reached.append(await reader.readexactly(1))
            writer.write(b"ok")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        bus = await asyncio.start_unix_server(session_socket, path=runtime / "bus")
        pulse = await asyncio.start_unix_server(session_socket, path=runtime / "pulse/native")
        code = (
            "import os,socket; "
            "paths=[os.environ['DBUS_SESSION_BUS_ADDRESS'].removeprefix('unix:path='),"
            "os.environ['PULSE_SERVER'].removeprefix('unix:')]; "
            "exec('for path in paths:\\n s=socket.socket(socket.AF_UNIX); s.connect(path); "
            "s.sendall(b\\\"x\\\"); assert s.recv(2)==b\\\"ok\\\"; s.close()')"
        )
        try:
            for use_runtime in (True, False):
                env = {"XDG_RUNTIME_DIR": str(runtime), "container": "pressure-vessel"}
                env["DBUS_SESSION_BUS_ADDRESS"] = (
                    "unix:path=/run/pressure-vessel/bus" if use_runtime else f"unix:path={runtime}/bus")
                env["PULSE_SERVER"] = (
                    "unix:/run/pressure-vessel/pulse/native" if use_runtime else f"unix:{runtime}/pulse/native")
                process = await guardian.spawn_user_process([sys.executable, "-c", code], env, self.test_account)
                try:
                    output, _ = await asyncio.wait_for(process.communicate(), 3)
                    self.assertEqual(process.returncode, 0, output.decode(errors="replace"))
                finally:
                    if process.returncode is None:
                        await guardian.terminate_owned_group(process)
                        await process.communicate()
        finally:
            bus.close()
            pulse.close()
            await bus.wait_closed()
            await pulse.wait_closed()
        self.assertEqual(reached, [b"x"] * 4)

    async def _new_session(self, argv, timeout=1.0, bus=None):
        active_bus = bus or FakeBus()
        scan_guardian = guardian.ScanGuardian(
            active_bus,
            Path(self.state_dir.name)
            / f"session-{len(list(Path(self.state_dir.name).glob('session-*')))}.json",
            coverage_interval=0.01,
        )
        account = self.test_account
        server_sock, client_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server_sock.close)
        self.addCleanup(client_sock.close)
        server_reader, server_writer = await asyncio.open_connection(
            sock=server_sock, limit=guardian.MAX_REQUEST_BYTES + 1
        )
        self.addAsyncCleanup(self._close_writer, server_writer)
        client_reader, client_writer = await asyncio.open_connection(
            sock=client_sock, limit=guardian.MAX_REQUEST_BYTES + 1
        )
        self.addAsyncCleanup(self._close_writer, client_writer)
        request = guardian.validate_launch_request({
            "argv": list(argv), "env": {}, "startup_timeout": timeout,
        })
        session = guardian.LaunchSession(scan_guardian, server_reader, server_writer, account, request)

        async def run_session():
            try:
                await session.run()
            finally:
                await self._close_writer(server_writer)

        task = asyncio.create_task(run_session())
        self.addAsyncCleanup(self._cleanup_session, session, task, client_writer)
        return scan_guardian, active_bus, session, task, client_reader, client_writer

    async def _collect_session(self, task, reader, timeout=5):
        messages = []
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout)
            if not line:
                break
            message = json.loads(line)
            messages.append(message)
            if "returncode" in message or "error" in message:
                break
        await asyncio.wait_for(task, timeout)
        return messages

    async def test_normal_exit_relays_markers_and_restores_before_ack(self):
        code = "print('Received first video packet ok', flush=True); print('Connection terminated: ok', flush=True)"
        scan_guardian, bus, _session, task, reader, writer = await self._new_session(
            [sys.executable, "-c", code]
        )
        messages = await self._collect_session(task, reader)
        self.assertEqual(messages[0].keys(), {"pid"})
        output = "".join(item.get("output", "") for item in messages)
        self.assertIn("Received first video packet", output)
        self.assertIn("Connection terminated:", output)
        self.assertEqual(messages[-1], {"returncode": 0})
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        writer.close()
        await writer.wait_closed()

    async def test_terminal_marker_kills_lingering_owned_process_before_restore(self):
        code = "import time; print('Connection terminated: done', flush=True); time.sleep(10)"
        with mock.patch.object(guardian, "TERMINAL_GRACE", 0.02):
            _scan_guardian, bus, _session, task, reader, writer = await self._new_session(
                [sys.executable, "-c", code], timeout=2
            )
            messages = await self._collect_session(task, reader)
        self.assertTrue(any("Connection terminated:" in item.get("output", "") for item in messages))
        self.assertLess(messages[-1]["returncode"], 0)
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        writer.close()
        await writer.wait_closed()

    async def test_startup_timeout_kills_child_and_returns_error_after_restore(self):
        code = "import time; print('waiting', flush=True); time.sleep(10)"
        _scan_guardian, bus, _session, task, reader, writer = await self._new_session(
            [sys.executable, "-c", code], timeout=0.05
        )
        messages = await self._collect_session(task, reader)
        self.assertIn("startup timeout", messages[-1]["error"])
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        writer.close()
        await writer.wait_closed()

    async def test_stdout_eof_while_child_lives_is_an_error_and_kills_it(self):
        code = "import os,time; os.close(1); os.close(2); time.sleep(10)"
        _scan_guardian, bus, _session, task, reader, writer = await self._new_session(
            [sys.executable, "-c", code], timeout=2
        )
        messages = await self._collect_session(task, reader)
        self.assertIn("stdout closed", messages[-1]["error"])
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        writer.close()
        await writer.wait_closed()

    async def test_client_eof_during_silent_child_stops_and_restores(self):
        _scan_guardian, bus, session, task, reader, writer = await self._new_session(
            [sys.executable, "-c", "import time; time.sleep(10)"], timeout=5
        )
        try:
            self.assertIn("pid", json.loads(await asyncio.wait_for(reader.readline(), 2)))
            writer.close()
            await writer.wait_closed()
            await asyncio.wait_for(task, 4)
        finally:
            if not writer.is_closing():
                writer.close()
                await writer.wait_closed()
            if not task.done():
                session.request_cancel("test cleanup")
                await asyncio.wait_for(task, 3)
        self.assertLess(session.process.returncode, 0)
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))

    async def test_client_eof_during_output_backpressure_stops_and_restores(self):
        code = "print('Received first video packet', flush=True); chunk='x'*60000; exec('while True: print(chunk, flush=True)')"
        _scan_guardian, bus, session, task, reader, writer = await self._new_session(
            [sys.executable, "-c", code], timeout=5
        )
        try:
            self.assertIn("pid", json.loads(await asyncio.wait_for(reader.readline(), 2)))
            first_output = json.loads(await asyncio.wait_for(reader.readline(), 2))
            self.assertIn("Received first video packet", first_output["output"])
            await asyncio.sleep(0.05)
            writer.close()
            await writer.wait_closed()
            await asyncio.wait_for(task, 5)
        finally:
            if not writer.is_closing():
                writer.close()
                await writer.wait_closed()
            if not task.done():
                session.request_cancel("test cleanup")
                await asyncio.wait_for(task, 3)
        self.assertLess(session.process.returncode, 0)
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))

    async def test_start_failure_restores_before_error_ack(self):
        _scan_guardian, bus, _session, task, reader, writer = await self._new_session(
            ["/no/such/absolute-stream-client"]
        )
        messages = await self._collect_session(task, reader)
        self.assertIn("Could not start the stream client", messages[-1]["error"])
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        writer.close()
        await writer.wait_closed()

    async def test_client_eof_during_acquire_cancels_before_spawn(self):
        class GatedBus(FakeBus):
            async def owner(self):
                self.owner_started.set()
                await self.owner_gate.wait()
                return await super().owner()

        bus = GatedBus()
        bus.owner_gate = asyncio.Event()
        scan_guardian = guardian.ScanGuardian(bus, Path(self.state_dir.name) / "eof.json")
        server_sock, client_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server_sock.close)
        self.addCleanup(client_sock.close)
        server_reader, server_writer = await asyncio.open_connection(sock=server_sock)
        self.addAsyncCleanup(self._close_writer, server_writer)
        client_reader, client_writer = await asyncio.open_connection(sock=client_sock)
        self.addAsyncCleanup(self._close_writer, client_writer)
        request = guardian.validate_launch_request({
            "argv": [sys.executable, "-c", "raise SystemExit(4)"], "env": {}, "startup_timeout": 1,
        })
        session = guardian.LaunchSession(scan_guardian, server_reader, server_writer,
                                         self.test_account, request)
        with mock.patch.object(guardian, "spawn_user_process", new=mock.AsyncMock()) as spawn:
            task = asyncio.create_task(session.run())
            self.addAsyncCleanup(
                self._cleanup_gated_session, bus, session, task, client_writer, server_writer
            )
            await asyncio.wait_for(bus.owner_started.wait(), 1)
            client_writer.close()
            await client_writer.wait_closed()
            await asyncio.wait_for(session.stop_event.wait(), 1)
            bus.owner_gate.set()
            await asyncio.wait_for(task, 3)
            server_writer.close()
            await server_writer.wait_closed()
            spawn.assert_not_awaited()
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))

    async def test_explicit_cancel_before_pid_waits_for_cleanup_ack(self):
        class GatedBus(FakeBus):
            async def owner(self):
                self.owner_started.set()
                await self.owner_gate.wait()
                return await super().owner()

        bus = GatedBus()
        bus.owner_gate = asyncio.Event()
        scan_guardian = guardian.ScanGuardian(bus, Path(self.state_dir.name) / "cancel.json")
        server_sock, client_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server_sock.close)
        self.addCleanup(client_sock.close)
        server_reader, server_writer = await asyncio.open_connection(sock=server_sock)
        self.addAsyncCleanup(self._close_writer, server_writer)
        client_reader, client_writer = await asyncio.open_connection(sock=client_sock)
        self.addAsyncCleanup(self._close_writer, client_writer)
        request = guardian.validate_launch_request({
            "argv": [sys.executable, "-c", "raise SystemExit(4)"], "env": {}, "startup_timeout": 1,
        })
        session = guardian.LaunchSession(scan_guardian, server_reader, server_writer,
                                         self.test_account, request)
        with mock.patch.object(guardian, "spawn_user_process", new=mock.AsyncMock()) as spawn:
            task = asyncio.create_task(session.run())
            self.addAsyncCleanup(
                self._cleanup_gated_session, bus, session, task, client_writer, server_writer
            )
            await asyncio.wait_for(bus.owner_started.wait(), 1)
            client_writer.write(b'{"cancel":true}\n')
            await client_writer.drain()
            await asyncio.wait_for(session.stop_event.wait(), 1)
            bus.owner_gate.set()
            messages = await self._collect_session(task, client_reader)
            server_writer.close()
            await server_writer.wait_closed()
            spawn.assert_not_awaited()
        self.assertEqual(messages[-1], {"returncode": 0})
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        client_writer.close()
        await client_writer.wait_closed()

    async def test_cancel_during_spawn_waits_for_child_cleanup(self):
        _scan_guardian, bus, session, task, reader, writer = await self._new_session(
            [sys.executable, "-c", "import time; time.sleep(10)"]
        )
        spawn_started = asyncio.Event()
        finish_spawn = asyncio.Event()
        actual_spawn = guardian.spawn_user_process

        async def delayed_spawn(argv, env, account):
            spawn_started.set()
            await finish_spawn.wait()
            return await actual_spawn(argv, env, account)

        with mock.patch.object(guardian, "spawn_user_process", new=delayed_spawn):
            await asyncio.wait_for(spawn_started.wait(), 2)
            writer.write(b'{"cancel":true}' + bytes([10]))
            await writer.drain()
            await asyncio.wait_for(session.stop_event.wait(), 1)
            finish_spawn.set()
            messages = await self._collect_session(task, reader)
        self.assertNotIn("pid", messages[0])
        self.assertEqual(messages[-1].keys(), {"returncode"})
        self.assertLess(session.process.returncode, 0)
        self.assertEqual(bus.properties[NETWORK]["bgscan"], encoded(ORIGINAL))
        writer.close()
        await writer.wait_closed()

    async def test_cancel_all_waits_for_every_session_cleanup_ack(self):
        class SessionStub:
            def __init__(self):
                self.finished = asyncio.get_running_loop().create_future()
                self.cancelled = asyncio.Event()
                self.failure = None
                self.cleanup_failure = None
                self.failure = "A previous stream launch failed after cleanup"

            def request_cancel(self, _reason, is_error=False):
                self.cancelled.set()

        account = current_account()
        server = guardian.GuardianServer(
            guardian.ScanGuardian(FakeBus(), Path(self.state_dir.name) / "cancel-all.json"), account
        )
        sessions = (SessionStub(), SessionStub())
        server.sessions.update(sessions)
        server_sock, client_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server_sock.close)
        self.addCleanup(client_sock.close)
        server_reader, server_writer = await asyncio.open_connection(sock=server_sock)
        self.addAsyncCleanup(self._close_writer, server_writer)
        client_reader, client_writer = await asyncio.open_connection(sock=client_sock)
        self.addAsyncCleanup(self._close_writer, client_writer)
        task = asyncio.create_task(server.handle_connection(server_reader, server_writer))
        self.addAsyncCleanup(
            self._cleanup_cancel_all, sessions, task, client_writer, server_writer
        )
        client_writer.write(b'{"cancel_all":true}' + bytes([10]))
        await client_writer.drain()
        await asyncio.gather(*(session.cancelled.wait() for session in sessions))
        self.assertFalse(task.done())
        for session in sessions:
            session.finished.set_result(None)
        self.assertEqual(json.loads(await asyncio.wait_for(client_reader.readline(), 2)),
                         {"returncode": 0})
        await task
        self.assertFalse(server._canceling)
        client_writer.close()
        await client_writer.wait_closed()

    async def test_invalid_requests_and_foreign_uid_are_rejected(self):
        for request in (
            {"argv": ["relative"], "env": {}, "startup_timeout": 1},
            {"argv": ["/bin/true"], "env": {"BAD=KEY": "x"}, "startup_timeout": 1},
            {"cancel_all": False},
        ):
            with self.assertRaises(guardian.ProtocolError):
                guardian.validate_launch_request(request)

        server_sock, client_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server_sock.close)
        self.addCleanup(client_sock.close)
        reader, writer = await asyncio.open_connection(sock=server_sock)
        self.addAsyncCleanup(self._close_writer, writer)
        client_reader, client_writer = await asyncio.open_connection(sock=client_sock)
        self.addAsyncCleanup(self._close_writer, client_writer)
        account = current_account()
        foreign = guardian.UserAccount(account.name, account.uid + 100000, account.gid,
                                       account.home, account.groups)
        server = guardian.GuardianServer(guardian.ScanGuardian(FakeBus(), self.state_path), foreign)
        await server.handle_connection(reader, writer)
        reply = json.loads(await asyncio.wait_for(client_reader.readline(), 2))
        self.assertIn("configured stream user", reply["error"])
        client_writer.close()
        await client_writer.wait_closed()

    async def test_installer_copies_root_helper_and_protects_socket_units(self):
        account = current_account()
        root = Path(self.state_dir.name) / "install-root"

        fchown = installer.os.fchown
        with mock.patch.object(installer.os, "fchown", wraps=fchown if os.geteuid() == 0 else None) as chown:
            if os.geteuid() != 0:
                chown.side_effect = lambda *_args: None
            installer.install_files(account.name, root=root, source_dir=ROOT / "defaults")
        helper = root / installer.HELPER_PATH.relative_to("/")
        service = root / installer.UNIT_DIR.relative_to("/") / installer.SERVICE_NAME
        socket_unit = root / installer.UNIT_DIR.relative_to("/") / installer.SOCKET_NAME
        source = ROOT / "defaults" / "python" / "lib" / "wifiscanguardian.py"
        self.assertEqual(helper.read_bytes(), source.read_bytes())
        self.assertEqual(helper.stat().st_mode & 0o777, 0o755)
        if os.geteuid() == 0:
            self.assertEqual(helper.stat().st_uid, 0)
            self.assertEqual(service.stat().st_uid, 0)
            self.assertEqual(socket_unit.stat().st_uid, 0)
        else:
            self.assertEqual(chown.call_count, 3)
        service_text = service.read_text()
        socket_text = socket_unit.read_text()
        self.assertIn("ExecStart=/usr/bin/python3 -I /usr/local/libexec/vibedeck-wifi-scan.py", service_text)
        self.assertIn("ExecStopPost=/usr/bin/python3 -I /usr/local/libexec/vibedeck-wifi-scan.py", service_text)
        self.assertIn("KillMode=control-group", service_text)
        self.assertIn("RuntimeDirectoryMode=0700", service_text)
        self.assertIn("SocketMode=0600", socket_text)
        self.assertIn("Accept=no", socket_text)
        self.assertIn(f"SocketUser={account.name}", socket_text)
        self.assertNotIn(str(ROOT), service_text + socket_text)

    async def test_reinstall_stops_old_helper_and_refuses_unresolved_journal(self):
        account = current_account()

        root = Path(self.state_dir.name) / "upgrade-root"
        units = root / "etc" / "systemd" / "system"
        units.mkdir(parents=True)
        (units / installer.SOCKET_NAME).write_text("old socket unit")
        (units / installer.SERVICE_NAME).write_text("old service unit")
        helper = root / "usr" / "local" / "libexec" / "vibedeck-wifi-scan.py"
        helper.parent.mkdir(parents=True)
        helper.write_text("old root helper")
        state = root / "run" / "vibedeck-wifi-scan" / "state.json"
        state.parent.mkdir(parents=True)
        state.write_text("pending restore")
        calls = []
        remove_on_restore = [True]
        real_lstat = installer.os.lstat

        def fake_lstat(path, *args, **kwargs):
            if Path(path) == helper:
                return SimpleNamespace(st_mode=0o100755, st_uid=0)
            return real_lstat(path, *args, **kwargs)

        def fake_run(command, **_kwargs):
            calls.append(("command", tuple(command)))
            if command[0] == "/usr/bin/python3" and remove_on_restore[0]:
                state.unlink()

        install_files = mock.Mock(side_effect=lambda user: calls.append(("copy", user)))
        with (
            mock.patch.object(installer, "UNIT_DIR", units),
            mock.patch.object(installer, "HELPER_PATH", helper),
            mock.patch.object(installer, "STATE_PATH", state),
            mock.patch.object(installer.os, "geteuid", return_value=0),
            mock.patch.object(installer.os, "lstat", side_effect=fake_lstat),
            mock.patch.object(installer.subprocess, "run", side_effect=fake_run),
            mock.patch.object(installer, "install_files", install_files),
        ):
            installer.install(account.name)
            restore = next(i for i, item in enumerate(calls)
                           if item[0] == "command" and item[1][0] == "/usr/bin/python3")
            copy = calls.index(("copy", account.name))
            self.assertLess(calls.index(("command", ("/usr/bin/systemctl", "stop",
                                                        installer.SOCKET_NAME))), restore)
            self.assertLess(calls.index(("command", ("/usr/bin/systemctl", "stop",
                                                        installer.SERVICE_NAME))), restore)
            self.assertLess(restore, copy)

            state.write_text("still pending")
            calls.clear()
            remove_on_restore[0] = False
            install_files.reset_mock()
            with self.assertRaisesRegex(ValueError, "still unresolved"):
                installer.install(account.name)
            install_files.assert_not_called()
            self.assertFalse(any(item[0] == "command" and item[1][-1] == "daemon-reload"
                                 for item in calls))
            self.assertTrue(state.exists())
            self.assertEqual(helper.read_text(), "old root helper")

    async def test_empty_state_recovery_does_not_leave_a_journal_file(self):
        self.guardian.store.write([])
        await self.guardian.recover()
        self.assertFalse(self.state_path.exists())

    async def _release_all_for_test(self):
        for lease in tuple(self.guardian._leases):
            try:
                await lease.release()
            except guardian.GuardianError:
                pass
        if self.guardian._monitor_task is not None:
            self.guardian._monitor_task.cancel()
            await asyncio.gather(self.guardian._monitor_task, return_exceptions=True)


if __name__ == "__main__":
    unittest.main()
