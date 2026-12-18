"""Run dependency-free client checks alongside the API regression suite."""
import pathlib
import shutil
import subprocess
import unittest


class ValidationTests(unittest.TestCase):
    def test_demo_without_corp(self):
        import threading
        from types import SimpleNamespace
        from wifi_beacon_scanner.backends import DemoConnMonitor
        from wifi_beacon_scanner.conn import ConnTracker

        monitor = DemoConnMonitor(ConnTracker(), threading.Lock(), SimpleNamespace(bss=[]))
        monitor._prefill(10000)

    @unittest.skipUnless(shutil.which("node"), "requires Node 18+")
    def test_validation(self):
        subprocess.run([shutil.which("node"), str(pathlib.Path(__file__).with_name("ap_validation.cjs"))],
                       check=True, timeout=30)
