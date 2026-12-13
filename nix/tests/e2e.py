import re
import time

TIMEOUT = 10


def prompt(name):
    return rf"(?m)pw-ok-{name}: *$"


def run_sudo(name):
    # The prompt is split in the command, so the echoed command can't match prompt().
    host.send_chars(f"clear; sudo -k; sudo -p 'pw-''ok-{name}: ' true; echo rc=$? > /tmp/{name}\n")


def wristauth_requests():
    return int(host.succeed("journalctl -t wristauth-pam | grep -c 'request .* sent' || true"))


start_all()
server.wait_for_unit("ntfy-sh.service")
server.wait_for_open_port(80)
host.wait_for_unit("wristauth-config.service")
host.wait_for_unit("multi-user.target")
host.wait_until_tty_matches("1", "alice@host")

with subtest("approved without a password"):
    host.systemctl("start sim-watch-approve")
    host.wait_for_unit("sim-watch-approve.service")
    run_sudo("approve")
    host.wait_for_file("/tmp/approve")
    assert host.succeed("cat /tmp/approve").strip() == "rc=0"
    assert not re.search(prompt("approve"), host.get_tty_text("1")), host.get_tty_text("1")

with subtest("denied falls back to the password at once"):
    host.systemctl("stop sim-watch-approve")
    host.systemctl("start sim-watch-deny")
    host.wait_for_unit("sim-watch-deny.service")
    run_sudo("deny")
    begin = time.monotonic()
    host.wait_until_tty_matches("1", prompt("deny"))
    assert "Waiting for your watch (password prompt after" in host.get_tty_text("1")
    elapsed = time.monotonic() - begin
    assert elapsed < TIMEOUT - 2, f"deny took {elapsed:.1f}s"
    host.send_chars("alicepw\n")
    host.wait_for_file("/tmp/deny")
    assert host.succeed("cat /tmp/deny").strip() == "rc=0"

with subtest("ntfy down falls back to the password"):
    host.systemctl("stop sim-watch-deny")
    host.systemctl("start sim-watch-approve")
    host.wait_for_unit("sim-watch-approve.service")
    server.systemctl("stop ntfy-sh")
    run_sudo("down")
    begin = time.monotonic()
    host.wait_until_tty_matches("1", prompt("down"))
    elapsed = time.monotonic() - begin
    assert elapsed < TIMEOUT + 5, f"fallback took {elapsed:.1f}s"
    host.send_chars("alicepw\n")
    host.wait_for_file("/tmp/down")
    assert host.succeed("cat /tmp/down").strip() == "rc=0"

with subtest("refused over ssh"):
    server.systemctl("start ntfy-sh")
    server.wait_for_open_port(80)
    host.systemctl("restart sim-watch-approve")
    host.wait_for_unit("sim-watch-approve.service")
    host.wait_for_open_port(22)

    # The watch approves again on the console, so an ssh failure isn't a broken watch.
    run_sudo("again")
    host.wait_for_file("/tmp/again")
    assert host.succeed("cat /tmp/again").strip() == "rc=0"

    before = wristauth_requests()
    ssh = "sshpass -p alicepw ssh -o StrictHostKeyChecking=no alice@host"
    server.fail(f"{ssh} sudo -n true")
    server.succeed(f"{ssh} 'echo alicepw | sudo -S true'")
    host.succeed("journalctl -t wristauth-pam | grep 'session is remote or has no seat'")
    assert wristauth_requests() == before, "wristauth sent a request for an ssh session"
