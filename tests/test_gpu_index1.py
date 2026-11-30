"""Exercise the BES1503 GPU decoder's 1-bit indexed image sources."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class GpuIndex1Test(unittest.TestCase):
    def test_index1(self):
        flags = shlex.split(subprocess.check_output(
            ['pkg-config', '--cflags', '--libs', 'glib-2.0'], text=True))
        with tempfile.TemporaryDirectory(prefix='gpu-index1-') as directory:
            binary = Path(directory) / 'gpu-index1'
            subprocess.run(['clang', '-O1', '-g', '-fsanitize=address,undefined',
                            str(ROOT / 'tests/test_gpu_index1.c'), *flags,
                            '-o', str(binary)], check=True)
            result = subprocess.check_output([str(binary)], text=True, env={
                **os.environ, 'UBSAN_OPTIONS': 'halt_on_error=1',
                'ASAN_OPTIONS': 'abort_on_error=1'})
            self.assertIn('GPU 1-bit indexed source passed', result)


if __name__ == '__main__':
    unittest.main()
