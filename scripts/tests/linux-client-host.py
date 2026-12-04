#!/usr/bin/env python3
"""Exercise the published .NET host against a test-only C ABI shim.

No root/TUN/server: verifies real POSIX signals and service exit behaviour.
Usage: python3 scripts/tests/linux-client-host.py dist/ubuntu-client
"""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

SHIM = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static void record(const char *event) {
    FILE *f = fopen(getenv("HOST_TEST_LOG"), "a");
    if (!f) abort();
    fprintf(f, "%s\n", event);
    fclose(f);
}
uintptr_t aether_client_create(const char *config) { (void)config; return 1; }
int aether_client_up(uintptr_t h) {
    (void)h;
    record("up-enter");
    if (getenv("HOST_TEST_SLOW_UP")) {
        struct timespec pause = {1, 0};
        while (nanosleep(&pause, &pause) != 0) {}
    }
    record("up-exit");
    return 0;
}
int aether_client_down(uintptr_t h) { (void)h; record("down"); return 0; }
int aether_client_free(uintptr_t h) { (void)h; record("free"); return 0; }
int aether_client_force_cleanup(void) { record("cleanup"); return 0; }
const char *aether_last_error(void) { return "test core error"; }
int aether_client_status(uintptr_t h, char *out, size_t len) {
    (void)h;
    const char *json = getenv("HOST_TEST_DEAD")
        ? "{\"up\":true,\"pump_alive\":false}"
        : "{\"up\":true,\"pump_alive\":true}";
    if (strlen(json) + 1 > len) return -1;
    strcpy(out, json);
    return 0;
}
"""


def wait_event(process, log, event):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if log.exists() and event in log.read_text().splitlines():
            return
        if process.poll() is not None:
            raise AssertionError(f"host exited before {event}: {process.communicate()}")
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {event}")


def main():
    source = Path(sys.argv[1]).resolve()
    assert (source / "AetherLink.Client").is_file(), "publish client first"
    with tempfile.TemporaryDirectory(prefix="aether-host-test-") as temp:
        root = Path(temp)
        app = root / "app"
        shutil.copytree(source, app, ignore=shutil.ignore_patterns("libaetherlink_core.so"))
        c_file = root / "shim.c"
        c_file.write_text(SHIM)
        subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
                        str(c_file), "-o", str(app / "libaetherlink_core.so")], check=True)
        config = root / "test.yaml"
        config.write_text("client: {}\n")
        log = root / "events"
        env = dict(os.environ, HOST_TEST_LOG=str(log), LD_LIBRARY_PATH=str(app))
        host = str(app / "AetherLink.Client")

        # systemd ExecStartPre/ExecStopPost must recover even if YAML is missing.
        subprocess.run([host, str(root / "missing.yaml"), "cleanup"], env=env, check=True)
        assert log.read_text().splitlines() == ["cleanup"]
        print("PASS cleanup without config")

        cases = [("int-connected", signal.SIGINT, "up-exit", {}, 0),
                 ("term-connected", signal.SIGTERM, "up-exit", {}, 0),
                 ("hup-connected", signal.SIGHUP, "up-exit", {}, 0),
                 ("term-during-up", signal.SIGTERM, "up-enter", {"HOST_TEST_SLOW_UP": "1"}, 0),
                 ("dead-pump", None, "up-exit", {"HOST_TEST_DEAD": "1"}, 1)]
        for name, sig, event, extra, expected in cases:
            log.write_text("")
            process = subprocess.Popen([host, str(config), "up"], env=dict(env, **extra),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                wait_event(process, log, event)
                if sig is not None:
                    process.send_signal(sig)
                stdout, stderr = process.communicate(timeout=15)
                assert process.returncode == expected, (name, process.returncode, stdout, stderr)
                assert log.read_text().splitlines() == ["up-enter", "up-exit", "down", "free"], name
                print(f"PASS {name}")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()


if __name__ == "__main__":
    main()
