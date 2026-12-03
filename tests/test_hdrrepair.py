import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "defaults" / "repair-flatpak-hdr.py"
SPEC = importlib.util.spec_from_file_location("repair_flatpak_hdr", SCRIPT)
repair_flatpak_hdr = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(repair_flatpak_hdr)


class FlatpakHdrRepairTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.home = root / "home"
        self.deployment = root / "deployment"
        self.host = root / "host"
        self.vendor_path = self.deployment / "files/share/vulkan/implicit_layer.d/VkLayer_FROG_gamescope_wsi.x86_64.json"
        self.vendor_path.parent.mkdir(parents=True)
        self.vendor = {
            "file_format_version": "1.2.0",
            "instance_extensions": ["VK_EXT_debug_utils"],
            "layer": {
                "name": repair_flatpak_hdr.LAYER_NAME,
                "type": "GLOBAL",
                "library_path": "/var/run/host/usr/lib/libVkLayer_FROG_gamescope_wsi_x86_64.so",
                "api_version": "1.3.276",
                "implementation_version": 1,
                "description": "Gamescope WSI layer",
                "enable_environment": {"ENABLE_GAMESCOPE_WSI": "1"},
                "disable_environment": {"DISABLE_GAMESCOPE_WSI": "1"},
                "functions": {"vkGetInstanceProcAddr": "vkGetInstanceProcAddr"},
            },
        }
        self._write_vendor()
        library_dir = self.host / "usr/lib64"
        library_dir.mkdir(parents=True)
        (library_dir / "libVkLayer_FROG_gamescope_wsi_x86_64.so").write_bytes(b"layer")
        (library_dir / "libstdc++.so.6").write_bytes(b"runtime")
        self.commands = []
        self.run_patch = patch.object(repair_flatpak_hdr.subprocess, "run", side_effect=self._flatpak)
        self.run_patch.start()
        self.addCleanup(self.run_patch.stop)

    def _write_vendor(self):
        self.vendor_path.write_text(json.dumps(self.vendor, indent=2) + "\n", encoding="utf-8")

    def _flatpak(self, args, **kwargs):
        self.commands.append((args, kwargs))
        if args[:3] == ["flatpak", "info", "--show-location"]:
            return subprocess.CompletedProcess(args, 0, stdout=f"{self.deployment}\n", stderr="")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    def test_repair_uses_user_path_host_lib64_and_preserves_vendor_metadata(self):
        vendor_bytes = self.vendor_path.read_bytes()
        target = repair_flatpak_hdr.repair(self.home, host_root=self.host)
        expected = (self.home / ".var/app" / repair_flatpak_hdr.APP_ID
                    / "config/vulkan/implicit_layer.d/vibedeck-gamescope-wsi.x86_64.json")
        self.assertEqual(target, expected)
        override = json.loads(target.read_text(encoding="utf-8"))
        layer = override["layer"]
        self.assertEqual(layer["library_path"], "/var/run/host/usr/lib64/libVkLayer_FROG_gamescope_wsi_x86_64.so")
        self.assertEqual(layer["description"], "Gamescope WSI layer" + repair_flatpak_hdr.OWNERSHIP_SUFFIX)
        self.assertEqual(layer["enable_environment"], self.vendor["layer"]["enable_environment"])
        self.assertEqual(layer["disable_environment"], self.vendor["layer"]["disable_environment"])
        self.assertEqual(layer["functions"], self.vendor["layer"]["functions"])
        self.assertEqual(override["instance_extensions"], self.vendor["instance_extensions"])
        self.assertEqual(self.vendor_path.read_bytes(), vendor_bytes)

        self.assertEqual(self.commands[0][0], ["flatpak", "info", "--show-location", repair_flatpak_hdr.APP_REF])
        self.assertEqual(self.commands[1][0], [
            "flatpak", "run", "--die-with-parent", "--branch=master", "--command=python3",
            "--env=LD_PRELOAD=/var/run/host/usr/lib64/libstdc++.so.6",
            repair_flatpak_hdr.APP_ID, "-c", repair_flatpak_hdr._PRELOAD_CHECK,
            "/var/run/host/usr/lib64/libVkLayer_FROG_gamescope_wsi_x86_64.so",
        ])
        self.assertEqual(self.commands[1][1]["timeout"], 30)
        self.assertTrue(self.commands[1][1]["capture_output"])

    def test_abi_preflight_failure_leaves_override_unchanged(self):
        def fail_preflight(args, **kwargs):
            self.commands.append((args, kwargs))
            if args[1] == "run":
                return subprocess.CompletedProcess(args, 1, stdout="", stderr="GLIBCXX_3.4.35 not found")
            return subprocess.CompletedProcess(args, 0, stdout=f"{self.deployment}\n", stderr="")

        self.run_patch.stop()
        with patch.object(repair_flatpak_hdr.subprocess, "run", side_effect=fail_preflight):
            target = repair_flatpak_hdr.manifest_path(self.home)
            with self.assertRaisesRegex(repair_flatpak_hdr.RepairError, "GLIBCXX_3.4.35"):
                repair_flatpak_hdr.repair(self.home, host_root=self.host)
            self.assertFalse(target.exists())

            target.parent.mkdir(parents=True)
            original = json.dumps({"layer": {
                "name": repair_flatpak_hdr.LAYER_NAME,
                "description": "Old repair" + repair_flatpak_hdr.OWNERSHIP_SUFFIX,
            }}).encode()
            target.write_bytes(original)
            with self.assertRaisesRegex(repair_flatpak_hdr.RepairError, "GLIBCXX_3.4.35"):
                repair_flatpak_hdr.repair(self.home, host_root=self.host)
            self.assertEqual(target.read_bytes(), original)

    def test_reinstall_refreshes_owned_override_from_vendor(self):
        target = repair_flatpak_hdr.repair(self.home, host_root=self.host)
        updated = json.loads(self.vendor_path.read_text(encoding="utf-8"))
        updated["layer"]["implementation_version"] = 2
        updated["layer"]["enable_environment"]["NEW_VENDOR_FLAG"] = "kept"
        self.vendor = updated
        self._write_vendor()

        self.assertEqual(repair_flatpak_hdr.repair(self.home, host_root=self.host), target)
        installed = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(installed["layer"]["implementation_version"], 2)
        self.assertEqual(installed["layer"]["enable_environment"]["NEW_VENDOR_FLAG"], "kept")
        self.assertTrue(installed["layer"]["description"].endswith(repair_flatpak_hdr.OWNERSHIP_SUFFIX))
        installed_bytes = target.read_bytes()
        self.assertEqual(repair_flatpak_hdr.repair(self.home, host_root=self.host), target)
        self.assertEqual(target.read_bytes(), installed_bytes)

    def test_remove_refuses_foreign_suffix_and_preserves_other_files(self):
        target = repair_flatpak_hdr.manifest_path(self.home)
        target.parent.mkdir(parents=True)
        foreign = {"layer": {
            "name": repair_flatpak_hdr.LAYER_NAME,
            "description": "Foreign config" + repair_flatpak_hdr.OWNERSHIP_SUFFIX + " edited",
        }}
        original = (json.dumps(foreign) + "\n").encode()
        target.write_bytes(original)
        sibling = target.parent / "keep.json"
        sibling.write_text("user data", encoding="utf-8")

        with self.assertRaisesRegex(repair_flatpak_hdr.RepairError, "foreign override"):
            repair_flatpak_hdr.remove(self.home)
        self.assertEqual(target.read_bytes(), original)
        self.assertEqual(sibling.read_text(encoding="utf-8"), "user data")
        self.assertEqual(self.commands, [])

    def test_repair_refuses_to_overwrite_foreign_override(self):
        target = repair_flatpak_hdr.manifest_path(self.home)
        target.parent.mkdir(parents=True)
        foreign = {"layer": {
            "name": repair_flatpak_hdr.LAYER_NAME,
            "description": "Other tool's layer",
        }}
        original = (json.dumps(foreign) + "\n").encode()
        target.write_bytes(original)

        with self.assertRaisesRegex(repair_flatpak_hdr.RepairError, "foreign override"):
            repair_flatpak_hdr.repair(self.home, host_root=self.host)
        self.assertEqual(target.read_bytes(), original)
        self.assertEqual(self.commands, [])


    def test_remove_deletes_only_owned_override(self):
        target = repair_flatpak_hdr.manifest_path(self.home)
        target.parent.mkdir(parents=True)
        owned = {"layer": {
            "name": repair_flatpak_hdr.LAYER_NAME,
            "description": "Gamescope WSI" + repair_flatpak_hdr.OWNERSHIP_SUFFIX,
        }}
        target.write_text(json.dumps(owned), encoding="utf-8")
        sibling = target.parent / "keep.json"
        sibling.write_text("user data", encoding="utf-8")

        self.assertTrue(repair_flatpak_hdr.remove(self.home))
        self.assertFalse(target.exists())
        self.assertEqual(sibling.read_text(encoding="utf-8"), "user data")
        self.assertEqual(self.commands, [])


if __name__ == "__main__":
    unittest.main()
