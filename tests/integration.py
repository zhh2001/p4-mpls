import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from topology import (
    HOST_CONFIG,
    LINKS,
    SWITCH_CONFIG,
    configure_network,
    create_network,
)
from topology import defer_signals, stop_process


INTERFACES = {
    f"{name}-eth{port}"
    for a, port_a, b, port_b in LINKS
    for name, port in ((a, port_a), (b, port_b))
}
PORTS = {
    config[field]
    for config in SWITCH_CONFIG.values()
    for field in ("grpc_port", "thrift_port")
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def port_is_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
            return True
    except OSError:
        return False


def wait_for_cleanup(pids=(), timeout=5):
    deadline = time.monotonic() + timeout
    while True:
        live_pids = [pid for pid in pids if Path("/proc", str(pid)).exists()]
        interfaces = sorted(
            name for name in INTERFACES if Path("/sys/class/net", name).exists()
        )
        namespaces = sorted(
            name for name in HOST_CONFIG if Path("/var/run/netns", name).exists()
        )
        ports = sorted(port for port in PORTS if port_is_open(port))
        if not (live_pids or interfaces or namespaces or ports):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"resources still active: processes={live_pids}, interfaces={interfaces}, "
                f"namespaces={namespaces}, ports={ports}"
            )
        time.sleep(0.05)


@contextmanager
def running_network(prefix, processes=()):
    with tempfile.TemporaryDirectory(prefix=prefix) as log_dir:
        runtime_path = Path(log_dir)
        switch_pids = []
        try:
            with create_network(runtime_path) as network:
                switch_pids = [switch.bmv2.pid for switch in network.switches.values()]
                try:
                    configure_network(network)
                    yield network
                finally:
                    with defer_signals(), ExitStack() as cleanup:
                        for process in processes:
                            cleanup.callback(stop_process, process)
        finally:
            if switch_pids:
                wait_for_cleanup(
                    [*switch_pids, *(process.pid for process in processes)]
                )
        require(runtime_path.exists(), "runtime directory disappeared too early")
    require(not runtime_path.exists(), "runtime directory was not removed")


def spawn_process(popen, command, processes, **options):
    with defer_signals():
        process = popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            **options,
        )
        processes.append(process)
    return process
