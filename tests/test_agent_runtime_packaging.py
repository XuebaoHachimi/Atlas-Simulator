"""Both build entry points keep previous artifacts through publication failures."""
import os
from pathlib import Path
import platform
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
APP_SCRIPT = SCRIPTS / "build-app.sh"


def publisher_source():
    return APP_SCRIPT.read_text().split("<<'PY_PUBLISH_APP'\n", 1)[1].split("\nPY_PUBLISH_APP\n", 1)[0]


def make_signed_app(app, version):
    contents = app / "Contents"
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
        namespace = {"__name__": "test_build_app"}
        exec(compile(publisher_source(), str(APP_SCRIPT), "exec"), namespace)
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
            (app / "Contents").unlink()
            make_signed_app(app, version)
        self.publish(self.source, self.target)
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", self.target], check=True)
        self.assertEqual(plistlib.loads((self.target / "Contents/Info.plist").read_bytes())["CFBundleVersion"], "2")


@unittest.skipUnless(sys.platform == "darwin" and platform.machine() == "arm64", "build.sh requires Apple Silicon")
class FullBuildPublicationTests(unittest.TestCase):
    """Run build.sh with fixture compilation and the real codesign publisher."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.dist = self.root / "dist"
        self.app = self.dist / "Atlas Simulator.app"
        self.candidate = self.root / "fixture/Atlas Simulator.app"
        make_signed_app(self.app, "1")
        make_signed_app(self.candidate, "2")
        self.archives = [self.dist / f"Atlas-Simulator-0.1.0-build2-release-{suffix}.tar.gz"
                         for suffix in ("engine-sources", "source")]
        self.sentinel = self.dist / "existing-release.dmg"
        for target in [self.sentinel, *self.archives]:
            target.write_bytes(b"previous artifact")
        for folder in ("docs", "Assets", "Sources", "engine", "scripts", ".github"):
            (self.root / folder).mkdir()
        for name, content in {"Package.swift": "", "VERSION": "0.1.0\n", "BUILD_NUMBER": "2\n",
                              "LICENSE": "", "README.md": "", "README.en.md": "", ".gitignore": ""}.items():
            (self.root / name).write_text(content)
        scripts = self.root / "scripts"
        for name in ("build.sh", "build-common.sh"):
            shutil.copyfile(SCRIPTS / name, scripts / name)
        (scripts / "build-engine.py").write_text(
            "def build_engine(work, engine, archive):\n"
            "    engine.mkdir()\n"
            "    archive.write_bytes(b'new engine sources')\n")
        stub = scripts / "build-app.sh"
        stub.write_text(
            "#!/bin/bash\nset -euo pipefail\n"
            'root="$(cd -- "$(dirname -- "$0")/.." && pwd)"\n'
            'test "$#" -eq 1\ntest -d "$1"\ntest "$AZKI_BUILD_CONFIGURATION" = release\n'
            'test -f "$root/dist/existing-release.dmg"\n'
            'python3 -B - "$root/fixture/Atlas Simulator.app" "$root/dist/Atlas Simulator.app" <<\'PY\'\n'
            + publisher_source() + "\nPY\n")
        stub.chmod(0o755)

    def build(self):
        environment = {key: value for key, value in os.environ.items() if key not in ("AZKI_WORK_DIR", "AZKI_BUILD_DIR")}
        return subprocess.run(["/bin/bash", self.root / "scripts/build.sh", "release"],
                              env=environment, capture_output=True, text=True, timeout=30)

    def assert_previous_release(self, inode):
        self.assertEqual(self.app.stat().st_ino, inode)
        self.assertEqual(self.sentinel.read_bytes(), b"previous artifact")
        self.assertEqual(list(self.root.glob(".atlas-sources.*")), [])
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", self.app], check=True)

    def test_bad_app_signature_leaves_preexisting_dist_artifacts(self):
        old_inode = self.app.stat().st_ino
        (self.candidate / "Contents/Info.plist").write_bytes(b"tampered")
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("codesign", result.stderr)
        self.assert_previous_release(old_inode)
        for archive in self.archives:
            self.assertEqual(archive.read_bytes(), b"previous artifact")

    def test_archive_target_conflict_leaves_previous_app_and_other_archive(self):
        old_inode = self.app.stat().st_ino
        self.archives[0].unlink()
        self.archives[0].mkdir()
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Source archive output must be a regular file", result.stderr)
        self.assert_previous_release(old_inode)
        self.assertEqual(self.archives[1].read_bytes(), b"previous artifact")

    def test_build_replaces_app_and_keeps_unrelated_artifacts(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", self.app], check=True)
        self.assertEqual(plistlib.loads((self.app / "Contents/Info.plist").read_bytes())["CFBundleVersion"], "2")
        self.assertEqual(self.archives[0].read_bytes(), b"new engine sources")
        with tarfile.open(self.archives[1], "r:gz") as sources:
            self.assertIn("Package.swift", sources.getnames())
        self.assertEqual(self.sentinel.read_bytes(), b"previous artifact")
        self.assertEqual(list(self.root.glob(".atlas-sources.*")), [])
