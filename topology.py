import argparse
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from p4net import Network
from p4net.cli import P4NetShell
from p4net.runtime import P4NetError
from p4net.topo import Topology


ROOT = Path(__file__).resolve().parent
TERMINATION_SIGNALS = (signal.SIGHUP, signal.SIGTERM)
CLEANUP_SIGNALS = (*TERMINATION_SIGNALS, signal.SIGINT)

HOST_CONFIG = {
    "h1": {
        "ip": "10.0.1.1/24",
        "mac": "02:00:00:00:01:01",
        "remote_subnet": "10.0.2.0/24",
        "gateway": "10.0.1.254",
        "gateway_mac": "02:00:00:01:01:01",
    },
    "h2": {
        "ip": "10.0.2.2/24",
        "mac": "02:00:00:00:02:02",
        "remote_subnet": "10.0.1.0/24",
        "gateway": "10.0.2.254",
        "gateway_mac": "02:00:00:04:02:01",
    },
}

SWITCH_CONFIG = {
    "s1": {"device_id": 1, "grpc_port": 50051, "thrift_port": 9090},
    "s2": {"device_id": 2, "grpc_port": 50052, "thrift_port": 9091},
    "s3": {"device_id": 3, "grpc_port": 50053, "thrift_port": 9092},
    "s4": {"device_id": 4, "grpc_port": 50054, "thrift_port": 9093},
}

PORT_MACS = {
    "s1": {1: "02:00:00:01:01:01", 2: "02:00:00:01:02:01"},
    "s2": {1: "02:00:00:02:01:01", 2: "02:00:00:02:02:01"},
    "s3": {1: "02:00:00:03:01:01", 2: "02:00:00:03:02:01"},
    "s4": {1: "02:00:00:04:01:01", 2: "02:00:00:04:02:01"},
}

LINKS = (
    ("h1", 0, "s1", 1),
    ("s1", 2, "s2", 1),
    ("s2", 2, "s3", 1),
    ("s3", 2, "s4", 1),
    ("s4", 2, "h2", 0),
)


def create_network(log_dir):
    topology = Topology()
    for name, config in HOST_CONFIG.items():
        topology.add_host(name, ip=config["ip"], mac=config["mac"])
    for name, config in SWITCH_CONFIG.items():
        topology.add_switch(name, **config, log_level="warn")
    for a, port_a, b, port_b in LINKS:
        topology.add_link(
            a,
            b,
            port_a=port_a,
            port_b=port_b,
            mac_a=PORT_MACS.get(a, {}).get(port_a),
            mac_b=PORT_MACS.get(b, {}).get(port_b),
        )
    return Network(topology, log_dir=log_dir, external_controller=True)


def run_network_command(*command, host=None):
    popen = subprocess.Popen if host is None else host.popen
    name = "switch namespace" if host is None else host.name
    try:
        with managed_process(popen, command) as process:
            output, _ = process.communicate(timeout=3)
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f"{name}: {' '.join(command)}: {error}") from error
    message = output.decode(errors="replace").strip()
    if process.poll() != 0:
        raise RuntimeError(f"{name}: {' '.join(command)} failed: {message}")
    return message


def configure_network(network):
    offloads = ("rx", "tx", "sg", "tso", "gso", "gro", "lro")
    settings = [item for name in offloads for item in (name, "off")]
    for link in network.topology.links:
        for endpoint in (link.a, link.b):
            run_network_command(
                "ethtool",
                "--offload",
                endpoint.iface_name,
                *settings,
                host=network.hosts.get(endpoint.node),
            )

    for name, config in HOST_CONFIG.items():
        host = network.host(name)
        (interface,) = host.interfaces
        run_network_command(
            "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1", host=host
        )
        run_network_command(
            "ip",
            "route",
            "replace",
            config["remote_subnet"],
            "via",
            config["gateway"],
            "dev",
            interface,
            host=host,
        )
        run_network_command(
            "ip",
            "neigh",
            "replace",
            config["gateway"],
            "lladdr",
            config["gateway_mac"],
            "nud",
            "permanent",
            "dev",
            interface,
            host=host,
        )


class TerminationRequested(BaseException):
    """Leave the CLI even when it handles ordinary command errors."""


@contextmanager
def handle_termination():
    def request_termination(_signum, _frame):
        raise TerminationRequested

    previous = {
        signum: signal.signal(signum, request_termination)
        for signum in TERMINATION_SIGNALS
    }
    try:
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


@contextmanager
def defer_signals():
    """Let the caller record child handles before delivering an interruption."""
    pending = []

    def remember(signum, _frame):
        pending.append(signum)

    previous = {signum: signal.signal(signum, remember) for signum in CLEANUP_SIGNALS}
    try:
        yield
    finally:
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, CLEANUP_SIGNALS)
        try:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        for signum in pending:
            signal.raise_signal(signum)


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


@contextmanager
def managed_process(popen, command, **options):
    process = None
    try:
        with defer_signals():
            process = popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                **options,
            )
        yield process
    finally:
        with defer_signals():
            stop_process(process)


def validate_controller_run(
    controller, device_config, p4info, election_id, controller_timeout, process_timeout
):
    controller = Path(controller).resolve()
    device_config = Path(device_config).resolve()
    p4info = Path(p4info).resolve()
    for path in (controller, device_config, p4info):
        if not path.is_file():
            raise RuntimeError(f"required artifact missing: {path}")
    if not os.access(controller, os.X_OK):
        raise RuntimeError(f"controller is not executable: {controller}")
    if election_id <= 0:
        raise RuntimeError("controller election ID must be positive")
    if (
        not math.isfinite(controller_timeout)
        or not math.isfinite(process_timeout)
        or controller_timeout <= 0
        or process_timeout <= controller_timeout
    ):
        raise RuntimeError("controller deadlines are invalid")
    return controller, device_config, p4info


def run_controller(
    controller,
    device_config,
    p4info,
    election_id=1,
    controller_timeout=20,
    process_timeout=30,
):
    controller, device_config, p4info = validate_controller_run(
        controller,
        device_config,
        p4info,
        election_id,
        controller_timeout,
        process_timeout,
    )
    command = [
        str(controller),
        "--device-config",
        str(device_config),
        "--p4info",
        str(p4info),
        "--election-id",
        str(election_id),
        "--timeout",
        f"{controller_timeout:g}s",
    ]
    try:
        with managed_process(
            subprocess.Popen, command, cwd=ROOT, text=True, start_new_session=True
        ) as process:
            output, _ = process.communicate(timeout=process_timeout)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("controller timed out") from error

    if process.returncode != 0:
        raise RuntimeError(
            f"controller failed with status {process.returncode}: {output.strip()}"
        )
    return output.strip()


@contextmanager
def bmv2_on_path(executable):
    binary = shutil.which(executable)
    if binary is None:
        raise RuntimeError(f"executable not found: {executable}")
    if executable == "simple_switch_grpc":
        yield
        return

    # P4Net resolves the switch executable on PATH.
    with tempfile.TemporaryDirectory(prefix="p4-mpls-bmv2-") as directory:
        (Path(directory) / "simple_switch_grpc").symlink_to(Path(binary).absolute())
        previous_path = os.environ.get("PATH")
        os.environ["PATH"] = os.pathsep.join((directory, previous_path or os.defpath))
        try:
            yield
        finally:
            if previous_path is None:
                del os.environ["PATH"]
            else:
                os.environ["PATH"] = previous_path


def main():
    parser = argparse.ArgumentParser(description="Run the MPLS topology with P4Net")
    parser.add_argument("--bmv2", default="simple_switch_grpc")
    parser.add_argument("--log-dir", type=Path)
    parser.add_argument("--controller", type=Path)
    parser.add_argument(
        "--device-config", type=Path, default=ROOT / "build" / "mpls.json"
    )
    parser.add_argument(
        "--p4info", type=Path, default=ROOT / "build" / "mpls.p4info.txtpb"
    )
    parser.add_argument("--controller-timeout", type=float, default=20)
    args = parser.parse_args()

    controller_args = None
    if args.controller is not None:
        try:
            controller_args = validate_controller_run(
                args.controller,
                args.device_config,
                args.p4info,
                1,
                args.controller_timeout,
                args.controller_timeout + 10,
            )
        except RuntimeError as error:
            parser.error(str(error))
    if os.geteuid() != 0:
        parser.error("the MPLS topology must run as root")

    try:
        with handle_termination(), ExitStack() as stack:
            log_dir = args.log_dir
            if log_dir is None:
                log_dir = Path(
                    stack.enter_context(tempfile.TemporaryDirectory(prefix="p4-mpls-"))
                )
            stack.enter_context(bmv2_on_path(args.bmv2))
            with create_network(log_dir) as network:
                configure_network(network)
                print("P4Runtime endpoints: 127.0.0.1:50051-50054", flush=True)
                if controller_args is not None:
                    print(
                        run_controller(
                            *controller_args,
                            controller_timeout=args.controller_timeout,
                            process_timeout=args.controller_timeout + 10,
                        ),
                        flush=True,
                    )
                P4NetShell(network, history_file=log_dir / "history").run()
    except (TerminationRequested, KeyboardInterrupt) as interruption:
        print("\nTermination requested", flush=True)
        return 130 if isinstance(interruption, KeyboardInterrupt) else 0
    except (P4NetError, RuntimeError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
