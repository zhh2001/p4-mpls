import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from integration import (
    PORTS,
    ROOT,
    port_is_open,
    require,
    running_network,
    wait_for_cleanup,
)
from topology import (
    HOST_CONFIG,
    PORT_MACS,
    SWITCH_CONFIG,
    handle_termination,
    run_network_command,
    stop_process,
)


def has_option(command, option, value):
    return any(
        arg == option and command[index + 1] == str(value)
        for index, arg in enumerate(command[:-1])
    )


def verify_host(host):
    name = host.name
    config = HOST_CONFIG[name]
    (interface,) = host.interfaces
    require(interface == f"{name}-eth0", f"{name}: incorrect interface")
    require(
        host.namespace.name == name and host.namespace.exists,
        f"{name}: namespace unavailable",
    )
    namespace = run_network_command("readlink", "/proc/self/ns/net", host=host)
    require(
        namespace != os.readlink("/proc/self/ns/net"),
        f"{name}: host shares the switch namespace",
    )

    addresses = run_network_command(
        "ip", "-o", "-4", "addr", "show", "dev", interface, host=host
    )
    require(config["ip"] in addresses, f"{name}: IPv4 address missing")
    actual_mac = run_network_command(
        "cat", f"/sys/class/net/{interface}/address", host=host
    )
    require(actual_mac == config["mac"], f"{name}: MAC address mismatch")

    route = run_network_command(
        "ip", "-4", "route", "show", config["remote_subnet"], host=host
    )
    require(f"via {config['gateway']}" in route, f"{name}: static route missing")
    require(f"dev {interface}" in route, f"{name}: route interface is incorrect")
    neighbor = run_network_command(
        "ip", "neigh", "show", config["gateway"], "dev", interface, host=host
    )
    require(config["gateway_mac"] in neighbor, f"{name}: static neighbor missing")
    require("PERMANENT" in neighbor, f"{name}: neighbor is not permanent")

    default_route = run_network_command(
        "ip", "-4", "route", "show", "default", host=host
    )
    require(not default_route, f"{name}: unexpected default route")
    ipv6_disabled = run_network_command(
        "sysctl", "-n", "net.ipv6.conf.all.disable_ipv6", host=host
    )
    require(ipv6_disabled == "1", f"{name}: IPv6 remains enabled")
    verify_offloads(interface, host=host)


def verify_offloads(interface, host=None):
    output = run_network_command("ethtool", "--show-offload", interface, host=host)
    for feature in (
        "rx-checksumming",
        "tx-checksumming",
        "scatter-gather",
        "tcp-segmentation-offload",
        "generic-segmentation-offload",
        "generic-receive-offload",
        "large-receive-offload",
    ):
        require(f"{feature}: off" in output, f"{interface}: {feature} remains enabled")


def verify_switch(switch):
    name = switch.name
    bmv2 = switch.bmv2
    config = SWITCH_CONFIG[name]
    proc = Path("/proc", str(bmv2.pid))
    require(bmv2.is_running(), f"{name}: BMv2 is not running")
    expected_executable = Path(shutil.which("simple_switch_grpc")).resolve()
    require(
        (proc / "exe").resolve() == expected_executable,
        f"{name}: unexpected executable",
    )
    require(
        os.readlink(proc / "ns/net") == os.readlink("/proc/self/ns/net"),
        f"{name}: wrong namespace",
    )
    require(bmv2.device_id == config["device_id"], f"{name}: incorrect device ID")
    require(
        bmv2.grpc_address == f"127.0.0.1:{config['grpc_port']}",
        f"{name}: incorrect gRPC address",
    )
    require(bmv2.thrift_port == config["thrift_port"], f"{name}: incorrect Thrift port")

    command = (proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
    require("--no-p4" in command, f"{name}: pipeline preloaded")
    require(
        has_option(command, "--device-id", bmv2.device_id),
        f"{name}: missing BMv2 device ID",
    )
    require(
        has_option(command, "--thrift-port", bmv2.thrift_port),
        f"{name}: missing BMv2 Thrift port",
    )
    require(
        command[command.index("--") + 1 :] == ["--grpc-server-addr", bmv2.grpc_address],
        f"{name}: incorrect P4Runtime arguments",
    )

    interfaces = [
        command[index + 1]
        for index, arg in enumerate(command[:-1])
        if arg in ("-i", "--interface")
    ]
    require(
        interfaces == [f"1@{name}-eth1", f"2@{name}-eth2"],
        f"{name}: incorrect BMv2 interfaces",
    )
    for port, expected_mac in PORT_MACS[name].items():
        interface = f"{name}-eth{port}"
        actual_mac = run_network_command("cat", f"/sys/class/net/{interface}/address")
        require(actual_mac == expected_mac, f"{interface}: port MAC mismatch")
        verify_offloads(interface)


def run_test():
    with running_network("p4-mpls-topology-") as network:
        require(network.external_controller, "unexpected managed P4Runtime controller")
        require(list(network.hosts) == ["h1", "h2"], "unexpected hosts")
        require(
            list(network.switches) == ["s1", "s2", "s3", "s4"], "unexpected switches"
        )
        links = [
            (link.a.iface_name, link.b.iface_name) for link in network.topology.links
        ]
        require(
            links
            == [
                ("h1-eth0", "s1-eth1"),
                ("s1-eth2", "s2-eth1"),
                ("s2-eth2", "s3-eth1"),
                ("s3-eth2", "s4-eth1"),
                ("s4-eth2", "h2-eth0"),
            ],
            "unexpected topology links",
        )
        require(
            len({switch.bmv2.pid for switch in network.switches.values()}) == 4,
            "BMv2 process IDs are not unique",
        )
        for switch in network.switches.values():
            verify_switch(switch)
        for host in network.hosts.values():
            verify_host(host)
        require(
            all(port_is_open(port) for port in PORTS), "runtime endpoint unavailable"
        )
    print("topology smoke test: PASS")


def wait_until(predicate, process, description, timeout=10):
    deadline = time.monotonic() + timeout
    while process.poll() is None and time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.001)
    raise AssertionError(f"{description} did not become ready")


def verify_interrupted_run(
    args, ready, description, controller_pid=None, signum=signal.SIGTERM
):
    with subprocess.Popen(
        [sys.executable, "-B", str(ROOT / "topology.py"), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as process:
        child_pids = []
        try:
            wait_until(ready, process, description)
            children = Path(f"/proc/{process.pid}/task/{process.pid}/children")
            child_pids = [int(pid) for pid in children.read_text().split()]
            process.send_signal(signum)
            output, _ = process.communicate(timeout=10)
            expected_status = 130 if signum == signal.SIGINT else 0
            require(
                process.returncode == expected_status
                and "Termination requested" in output,
                output,
            )
        finally:
            stop_process(process)
            if controller_pid and controller_pid.exists():
                child_pids.append(int(controller_pid.read_text()))
            wait_for_cleanup(child_pids)


def check_interruption():
    wait_for_cleanup()
    verify_interrupted_run([], Path("/var/run/netns/h1").exists, "host namespace")
    verify_interrupted_run(
        [], Path("/var/run/netns/h1").exists, "host namespace", signum=signal.SIGINT
    )
    with tempfile.TemporaryDirectory(prefix="p4-mpls-interrupt-") as directory:
        directory = Path(directory)
        pid_file = directory / "controller.pid"
        controller = directory / "controller"
        controller.write_text(
            "#!/bin/sh\n"
            f"printf '%s' \"$$\" > {shlex.quote(str(pid_file))}\n"
            "exec sleep 12\n"
        )
        controller.chmod(0o700)
        artifact = directory / "pipeline"
        artifact.touch()
        verify_interrupted_run(
            [
                "--controller",
                str(controller),
                "--device-config",
                str(artifact),
                "--p4info",
                str(artifact),
            ],
            lambda: pid_file.exists() and pid_file.stat().st_size != 0,
            "external controller",
            controller_pid=pid_file,
        )
    print("topology and controller interruption cleanup: PASS")


def main():
    require(os.geteuid() == 0, "topology test must run as root")
    with handle_termination():
        run_test()
        check_interruption()


if __name__ == "__main__":
    main()
