import json
import tempfile
import unittest
from pathlib import Path

from lib.hdrcompat import (LAYER_NAME, OWNERSHIP_SUFFIX, flatpak_hdr_options,
                           manifest_path)


class FlatpakHdrOptionsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "home"
        self.host_library = self.root / "usr" / "lib64" / "libVkLayer_FROG_gamescope_wsi_x86_64.so"
        self.host_cpp = self.host_library.with_name("libstdc++.so.6")
        self.host_library.parent.mkdir(parents=True)
        self.host_library.touch()
        self.host_cpp.touch()
        self.sandbox_library = "/var/run/host" + str(self.host_library)
        self.sandbox_cpp = "/var/run/host" + str(self.host_cpp)
        self.override = manifest_path(self.home)

    def write_override(self, **layer_changes):
        layer = {
            "name": LAYER_NAME,
            "type": "GLOBAL",
            "library_path": self.sandbox_library,
            "api_version": "1.3.280",
            "implementation_version": 1,
            "description": "Gamescope WSI" + OWNERSHIP_SUFFIX,
            "functions": {"vkGetInstanceProcAddr": "vkGetInstanceProcAddr"},
            "enable_environment": {"ENABLE_GAMESCOPE_WSI": "1"},
            "disable_environment": {"DISABLE_GAMESCOPE_WSI": "1"},
        }
        layer.update(layer_changes)
        self.override.parent.mkdir(parents=True, exist_ok=True)
        self.override.write_text(json.dumps({
            "file_format_version": "1.0.0",
            "layer": layer,
        }), encoding="utf-8")

    def test_manifest_path_uses_moonlight_flatpak_user_config(self):
        self.assertEqual(
            manifest_path(self.home),
            self.home / ".var" / "app" / "com.moonlight_stream.Moonlight" /
            "config" / "vulkan" / "implicit_layer.d" /
            "vibedeck-gamescope-wsi.x86_64.json")

    def test_absent_override_returns_no_flatpak_options(self):
        self.assertEqual(flatpak_hdr_options(home=self.home), [])

    def test_owned_override_preloads_host_cpp_before_existing_preload(self):
        self.write_override(implementation_version="1")
        env = {
            "LD_PRELOAD": "/custom/lib.so",
            "DISABLE_GAMESCOPE_WSI": "1",
        }
        original_env = env.copy()

        self.assertEqual(flatpak_hdr_options(env=env, home=self.home), [
            "--env=ENABLE_GAMESCOPE_WSI=1",
            f"--env=LD_PRELOAD={self.sandbox_cpp}:/custom/lib.so",
        ])
        self.assertEqual(env, original_env)

    def test_malformed_and_foreign_overrides_fail_actionably(self):
        self.override.parent.mkdir(parents=True)
        self.override.write_text("{", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "malformed"):
            flatpak_hdr_options(home=self.home)

        self.write_override(description="Vendor Gamescope WSI")
        with self.assertRaisesRegex(RuntimeError, "not owned by Vibedeck"):
            flatpak_hdr_options(home=self.home)
        self.write_override(enable_environment={})
        with self.assertRaisesRegex(RuntimeError, "malformed"):
            flatpak_hdr_options(home=self.home)


    def test_library_path_must_be_sandbox_host_absolute_and_parent_free(self):
        for library_path in (
                "/usr/lib64/libVkLayer_FROG_gamescope_wsi_x86_64.so",
                "/var/run/host/tmp/../usr/lib64/libVkLayer_FROG_gamescope_wsi_x86_64.so",
                "relative/library.so"):
            with self.subTest(library_path=library_path):
                self.write_override(library_path=library_path)
                with self.assertRaisesRegex(RuntimeError, "invalid library_path"):
                    flatpak_hdr_options(home=self.home)

    def test_missing_host_layer_or_cpp_runtime_fails_actionably(self):
        self.write_override()
        for missing in (self.host_library, self.host_cpp):
            with self.subTest(missing=missing):
                missing.unlink()
                with self.assertRaisesRegex(RuntimeError, "missing host file"):
                    flatpak_hdr_options(home=self.home)
                missing.touch()
