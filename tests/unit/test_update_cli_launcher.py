import importlib.util
import os
from pathlib import Path
import signal
import socket
import subprocess
import time


LAUNCHER = Path(__file__).resolve().parents[2] / "scripts" / "updateCLI-bcc"
RUNNER = LAUNCHER.with_name("bcc-shared-cli-update-runner.py")


def test_runner_sends_public_phase_to_the_service_manager(monkeypatch, capsys):
    spec = importlib.util.spec_from_file_location("update_runner", RUNNER)
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
        receiver.bind(f"\0bcc-cli-test-{os.getpid()}")
        receiver.settimeout(1)
        monkeypatch.setenv("NOTIFY_SOCKET", "@" + receiver.getsockname()[1:].decode())
        runner.report_progress("Verifying and installing the staged release.")
        assert receiver.recv(512) == b"STATUS=Verifying and installing the staged release."
    assert capsys.readouterr().out == "Verifying and installing the staged release.\n"


def test_manual_update_starts_only_the_shared_service(tmp_path):
    sudo = tmp_path / "sudo"
    sudo.write_text('#!/bin/sh\n[ "$1" != -v ] || exit 0\nprintf "%s\\n" "$@"\nexit 42\n')
    sudo.chmod(0o700)
    # A failed service start must not stage packages in the caller's HOME
    # or print status that could be mistaken for a successful update.
    home = tmp_path / "home"
    home.mkdir()
    result = subprocess.run(
        ["/bin/sh", str(LAUNCHER)],
        env={**os.environ, "PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(home)},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 42, result.stderr
    assert result.stdout == ""
    assert "-n\n/usr/bin/systemctl\nstart\nbcc-shared-cli-update.service\n" in result.stderr
    assert "Starting the shared CLI update" in result.stderr
    assert "Update failed (exit 42)" in result.stderr
    assert "Update complete" not in result.stderr
    assert list(home.iterdir()) == []


def test_manual_update_reports_progress_while_service_is_active(tmp_path):
    for name, body in {
        "sudo": '[ "$1" != -v ] || exit 0; /bin/sleep 0.5; exit 42',
        "systemctl": "printf 'StatusText=Verifying and installing the staged release.\\nActiveState=activating\\n'",
        "sleep": (
            'if [ ! -e "$HOME/tick" ]; then touch "$HOME/tick"; '
            "else exec /bin/sleep 30; fi"
        ),
    }.items():
        executable = tmp_path / name
        executable.write_text(f"#!/bin/sh\n{body}\n")
        executable.chmod(0o700)
    result = subprocess.run(
        ["/bin/sh", str(LAUNCHER)],
        env={**os.environ, "PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 42
    assert result.stdout == ""
    assert result.stderr.index("Verifying and installing the staged release.") < result.stderr.index("Update failed")


def test_term_interrupts_the_launcher_without_stopping_the_unit(tmp_path):
    sudo = tmp_path / "sudo"
    sudo.write_text('#!/bin/sh\n[ "$1" != -v ] || exit 0\nprintf "%s\\n" "$@" > "$HOME/started"\nexec /bin/sleep 30\n')
    sudo.chmod(0o700)
    with subprocess.Popen(
        ["/bin/sh", str(LAUNCHER)],
        env={**os.environ, "PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(tmp_path)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    ) as process:
        try:
            for _ in range(100):
                if (tmp_path / "started").exists():
                    break
                time.sleep(0.01)
            else:
                raise AssertionError("start client did not run")
            process.terminate()
            process.communicate(timeout=4)
            assert process.returncode == 143
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    assert (tmp_path / "started").read_text().splitlines() == [
        "-n", "/usr/bin/systemctl", "start", "bcc-shared-cli-update.service",
    ]


def test_manual_update_reports_selected_versions_without_changing_json(tmp_path):
    controller = tmp_path / "controller.py"
    receipt = '{"providers":{"codex":{"version":"1.2.3"},"agy":{"version":"4.5.6"}}}'
    controller.write_text(f"print({receipt!r})\n")
    launcher = tmp_path / "updateCLI"
    launcher.write_text(LAUNCHER.read_text().replace('/usr/local/libexec/bcc-shared-cli.py', str(controller)))
    sudo = tmp_path / "sudo"
    sudo.write_text("#!/bin/sh\nexit 0\n")
    sudo.chmod(0o700)
    hermes = tmp_path / "hermes"
    hermes.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "    printf 'Hermes Agent v0.23.4 (2026.9.24)\\n'\n"
        "    exit 0\n"
        "fi\n"
        "exit 0\n"
    )
    hermes.chmod(0o700)
    env = {**os.environ, "PATH": f"{tmp_path}:/usr/bin:/bin"}
    result = subprocess.run(["/bin/sh", str(launcher)], env=env, capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    assert result.stdout == receipt + "\n"
    assert "OK: codex 1.2.3" in result.stderr
    assert "OK: agy 4.5.6" in result.stderr
    assert "Fury / Hermes update command succeeded" in result.stderr
    assert "Fury / Hermes executable healthy: Hermes Agent v0.23.4" in result.stderr
    status = subprocess.run(["/bin/sh", str(launcher), "--status"], env=env, capture_output=True, text=True, timeout=5)
    assert status.returncode == 0 and status.stdout == result.stdout and status.stderr == ""
