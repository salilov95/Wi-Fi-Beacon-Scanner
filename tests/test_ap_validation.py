"""Run dependency-free client checks alongside the API regression suite."""
import pathlib
import shutil
import subprocess
import unittest


class ValidationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "requires Node 18+")
    def test_validation(self):
        subprocess.run([shutil.which("node"), str(pathlib.Path(__file__).with_name("ap_validation.cjs"))],
                       check=True, timeout=30)
