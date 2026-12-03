import asyncio
import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import AsyncMock, patch

from lib import logger, utils
from lib.plugin import settings


def backend_module():
    buddy = types.ModuleType("lib.buddyclient")
    buddy.BuddyClient = object
    buddy.AbortHostStateChangeResult = dict
    requests = types.ModuleType("lib.buddyrequests")
    for name in ("SteamUiMode", "SteamUiModeResponse", "CurrentUserResponse"):
        setattr(requests, name, dict)
    requests.BuddyException = Exception
    gamestream = types.ModuleType("lib.gamestreaminfo")
    spec = importlib.util.spec_from_file_location("vibedeck_backend_test", Path(__file__).resolve().parents[1] / "main.py")
    module = importlib.util.module_from_spec(spec)
    with patch.dict("sys.modules", {"lib.buddyclient": buddy, "lib.buddyrequests": requests, "lib.gamestreaminfo": gamestream}), \
         patch.object(logger, "set_logger_settings"), \
         patch.object(settings, "UserSettingsManager"), patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(module)
    return module


class BackendScanCleanupTests(unittest.IsolatedAsyncioTestCase):
    async def test_stop_waits_for_owned_stream_cleanup(self):
        backend = backend_module()
        plugin = backend.Plugin()
        entered = asyncio.Event()
        restored = asyncio.Event()
        async def release():
            entered.set()
            await restored.wait()
        with patch.object(backend, "cancel_all", side_effect=release), \
             patch.object(utils, "ProcessReaper") as reaper:
            stopping = asyncio.create_task(plugin.kill_runner())
            await asyncio.wait_for(entered.wait(), 1)
            self.assertFalse(stopping.done())
            restored.set()
            await asyncio.wait_for(stopping, 1)
            reaper.assert_called_once_with("moondeckrun.py")
            reaper.return_value.send_terminate.assert_called_once_with(children=False)

    async def test_restoration_failure_is_not_reported_as_success(self):
        backend = backend_module()
        plugin = backend.Plugin()
        with patch.object(backend, "cancel_all", AsyncMock(side_effect=RuntimeError("restore failed"))), \
             patch.object(utils, "ProcessReaper"), \
             patch.object(backend, "set_result"), \
             patch.object(backend, "change_moondeck_runner_ready_state"):
            with self.assertRaisesRegex(RuntimeError, "restore failed"):
                await plugin.kill_runner()


if __name__ == "__main__":
    unittest.main()
