"""Supply the checkout's firmware metadata to the standalone Engine Runtime."""
from pathlib import Path
import runpy
import sys


def main():
    catalog_root = Path(sys.argv.pop(1))
    runtime = Path(sys.argv[1])
    sys.argv = sys.argv[1:]
    sys.path.insert(0, str(runtime.parent))
    from azki_simulator import bundled_runtime, firmware_catalog
    original = firmware_catalog.FirmwareCatalog

    def catalog(_bundle_root, library_root=None, *, distribution=None):
        return original(catalog_root, library_root, distribution=distribution)

    bundled_runtime.FirmwareCatalog = firmware_catalog.FirmwareCatalog = catalog
    runpy.run_path(str(runtime), run_name="__main__")


if __name__ == "__main__":
    main()
