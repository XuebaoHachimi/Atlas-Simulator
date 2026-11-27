"""The build-app publisher keeps the previous bundle through publication failures."""
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/build-app.sh"


@unittest.skipUnless(sys.platform == "darwin", "App publication uses Darwin renamex_np")
class AppPublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "prepared" / "Atlas Simulator.app"
        self.target = self.root / "dist" / self.source.name
        self.source.mkdir(parents=True)
        self.target.mkdir(parents=True)
        (self.source / "Contents").write_text("new")
        (self.target / "Contents").write_text("old")
        shell = SCRIPT.read_text()
        script = shell.split("<<'PY_PUBLISH_APP'\n", 1)[1].split("\nPY_PUBLISH_APP\n", 1)[0]
        namespace = {"__name__": "test_build_app"}
        exec(compile(script, str(SCRIPT), "exec"), namespace)
        self.publish = namespace["publish_app"]
        self.namespace = namespace

    def commands(self, *, fail=None):
        def run(arguments, *, check):
            executable, *_, target = arguments
            if executable == "/usr/bin/ditto":
                self.assertEqual(target.parent.parent, self.target.parent.parent)
                self.assertEqual(target.parent.stat().st_dev, self.target.parent.stat().st_dev)
                if fail == "copy":
                    target.mkdir()
                    raise subprocess.CalledProcessError(1, arguments)
                shutil.copytree(arguments[-2], target)
            else:
                self.assertEqual(arguments[1:4], ["--verify", "--deep", "--strict"])
                phase = "published" if target == self.target else "staged"
                self.assertEqual((target / "Contents").read_text(), "new")
                if phase == "staged" and fail != "first-install":
                    self.assertEqual((self.target / "Contents").read_text(), "old")
                if phase == fail:
                    raise subprocess.CalledProcessError(1, arguments)
        return run

    def test_replace_existing_app_after_staged_verification(self):
        with patch("subprocess.run", side_effect=self.commands()):
            self.publish(self.source, self.target)
        self.assertEqual((self.target / "Contents").read_text(), "new")
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])
        self.assertEqual(list(self.root.glob(".atlas-app-*")), [])

    def test_copy_and_both_signature_failures_preserve_original_app(self):
        old_inode = self.target.stat().st_ino
        for stage in ("copy", "staged", "published"):
            with self.subTest(stage=stage), patch("subprocess.run", side_effect=self.commands(fail=stage)):
                with self.assertRaises(subprocess.CalledProcessError):
                    self.publish(self.source, self.target)
                self.assertEqual((self.target / "Contents").read_text(), "old")
                self.assertEqual(self.target.stat().st_ino, old_inode)
                self.assertEqual(list(self.target.parent.iterdir()), [self.target])
                self.assertEqual(list(self.root.glob(".atlas-app-*")), [])

    def test_atomic_exchange_failure_leaves_old_app(self):
        def fail_exchange(*paths):
            raise OSError("swap failed")

        with patch("subprocess.run", side_effect=self.commands()), \
             patch.dict(self.namespace, swap_apps=fail_exchange):
            with self.assertRaisesRegex(OSError, "swap failed"):
                self.publish(self.source, self.target)
        self.assertEqual((self.target / "Contents").read_text(), "old")
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])

    def test_install_without_previous_app(self):
        shutil.rmtree(self.target)
        with patch("subprocess.run", side_effect=self.commands(fail="first-install")):
            self.publish(self.source, self.target)
        self.assertEqual((self.target / "Contents").read_text(), "new")

    def test_refuses_replacement_of_symlink(self):
        previous = self.target.with_name("saved")
        self.target.rename(previous)
        self.target.symlink_to(previous)
        with patch("subprocess.run", side_effect=self.commands()) as run:
            with self.assertRaisesRegex(ValueError, "real directory"):
                self.publish(self.source, self.target)
            run.assert_not_called()
        self.assertTrue(self.target.is_symlink())
        self.assertEqual((self.target / "Contents").read_text(), "old")

    def test_real_ad_hoc_signature_survives_publication(self):
        for app, version in ((self.source, "2"), (self.target, "1")):
            contents = app / "Contents"
            contents.unlink()
            executable = contents / "MacOS/AzkiSimulator"
            executable.parent.mkdir(parents=True)
            shutil.copyfile("/usr/bin/true", executable)
            executable.chmod(0o755)
            (contents / "Info.plist").write_bytes(plistlib.dumps({
                "CFBundleExecutable": executable.name, "CFBundleIdentifier": "com.hachimi.atlas.simulator",
                "CFBundlePackageType": "APPL", "CFBundleVersion": version,
            }))
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", app],
                           check=True, capture_output=True)
        self.publish(self.source, self.target)
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", self.target], check=True)
        self.assertEqual(plistlib.loads((self.target / "Contents/Info.plist").read_bytes())["CFBundleVersion"], "2")
