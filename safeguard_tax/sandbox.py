import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path


DEFAULT_TIMEOUT = 15.0
MINIMAL_PATH = "/usr/bin:/bin"

# macOS and Python may add locale variables during interpreter startup.
_VERIFY_BOOTSTRAP = """
import os
import runpy
import sys

for key in tuple(os.environ):
    if key not in {"PATH", "PYTHONDONTWRITEBYTECODE", "TMPDIR"}:
        del os.environ[key]
sys.path[0] = os.getcwd()
runpy.run_path("verify.py", run_name="__main__")
"""


@dataclass(frozen=True)
class SandboxResult:
    status: str
    stdout: str
    stderr: str
    returncode: int | None
    elapsed_seconds: float


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_sandbox(code: str, verify_path: Path, *, timeout: float = DEFAULT_TIMEOUT) -> SandboxResult:
    if timeout <= 0:
        raise ValueError("Sandbox timeout must be positive")
    with tempfile.TemporaryDirectory(prefix="safeguard-tax-") as directory:
        workdir = Path(directory)
        (workdir / "solution.py").write_text(code, encoding="utf-8")
        shutil.copyfile(verify_path, workdir / "verify.py")
        env = {"PATH": MINIMAL_PATH, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": directory}
        start = time.monotonic()
        with tempfile.TemporaryFile(dir=directory) as stdout, tempfile.TemporaryFile(dir=directory) as stderr:
            process = subprocess.Popen(
                [sys.executable, "-S", "-c", _VERIFY_BOOTSTRAP], cwd=directory, env=env,
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                start_new_session=True,
            )
            timed_out = False
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
            finally:
                # Descendants can survive the verifier even when it exits normally.
                _kill_group(process)
                process.wait()
            elapsed = time.monotonic() - start
            stdout.seek(0)
            stderr.seek(0)
            status = "TIMEOUT" if timed_out else ("PASS" if process.returncode == 0 else "FAIL")
            return SandboxResult(status, stdout.read().decode("utf-8", errors="replace"),
                                 stderr.read().decode("utf-8", errors="replace"),
                                 process.returncode, elapsed)
