import os
import subprocess
import sys
from pathlib import Path

from integration import (
    PORTS,
    ROOT,
    port_is_open,
    require,
    running_network,
    spawn_process,
)
from topology import HOST_CONFIG, handle_termination, run_controller, stop_process


def execute_controller(controller, device_config, p4info, extra_args, processes):
    process = spawn_process(
        subprocess.Popen,
        [
            str(controller),
            "--device-config",
            str(device_config),
            "--p4info",
            str(p4info),
            "--timeout",
            "20s",
            *extra_args,
        ],
        processes,
        cwd=ROOT,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        output, error_output = process.communicate(timeout=30)
    except subprocess.TimeoutExpired as error:
        stop_process(process)
        raise AssertionError("controller timed out") from error
    return process.returncode, output.splitlines(), error_output


def run_ping(network, source_name, target_name, identifier, processes):
    source = network.host(source_name)
    (interface,) = source.interfaces
    target_ip = HOST_CONFIG[target_name]["ip"].partition("/")[0]
    process = spawn_process(
        source.popen,
        [
            "env",
            "LC_ALL=C",
            "ping",
            "-4",
            "-n",
            "-q",
            "-c",
            "3",
            "-i",
            "0.1",
            "-W",
            "1",
            "-I",
            interface,
            "-e",
            str(identifier),
            target_ip,
        ],
        processes,
        stderr=subprocess.STDOUT,
    )
    try:
        output, _ = process.communicate(timeout=3)
    except subprocess.TimeoutExpired as error:
        stop_process(process)
        raise AssertionError(
            f"{source_name} to {target_name} ping timed out"
        ) from error

    output = output.decode(errors="replace")
    summary = "3 packets transmitted, 3 received, 0% packet loss"
    require(
        process.poll() == 0,
        f"{source_name} to {target_name} failed: {output.strip()}",
    )
    require(
        summary in output,
        f"{source_name} to {target_name} was incomplete: {output.strip()}",
    )
    require(
        "duplicate" not in output.lower(),
        f"{source_name} to {target_name} duplicated packets",
    )


def run_test(controller, device_config, p4info):
    processes = []
    with running_network("p4-mpls-controller-", processes) as network:
        returncode, output, error_output = execute_controller(
            controller,
            device_config,
            p4info,
            ["--verify-only"],
            processes,
        )
        require(returncode != 0, "verification unexpectedly accepted empty switches")
        require(not output, f"unexpected verification output: {output!r}")
        require(
            error_output.startswith("s1: verify pipeline:"),
            f"unclear incomplete-configuration error: {error_output!r}",
        )

        configured = run_controller(
            controller,
            device_config,
            p4info,
            election_id=2,
            controller_timeout=20,
            process_timeout=30,
        )
        require(
            configured.splitlines()
            == [
                "s1: pipeline and 2 entries verified",
                "s2: pipeline and 2 entries verified",
                "s3: pipeline and 2 entries verified",
                "s4: pipeline and 2 entries verified",
                "configured 4 switches",
            ],
            f"unexpected controller output: {configured!r}",
        )

        returncode, verified, error_output = execute_controller(
            controller,
            device_config,
            p4info,
            ["--verify-only", "--election-id", "3"],
            processes,
        )
        require(returncode == 0, f"verification failed: {error_output.strip()}")
        require(not error_output, f"unexpected verification stderr: {error_output}")
        require(
            verified
            == [
                "s1: pipeline and 2 entries verified",
                "s2: pipeline and 2 entries verified",
                "s3: pipeline and 2 entries verified",
                "s4: pipeline and 2 entries verified",
                "verified 4 switches",
            ],
            f"unexpected verification output: {verified!r}",
        )

        run_ping(network, "h1", "h2", 41001, processes)
        run_ping(network, "h2", "h1", 42002, processes)

        for switch in network.switches.values():
            require(
                switch.bmv2.is_running(),
                f"{switch.name}: BMv2 exited during configuration",
            )
        require(
            all(port_is_open(port) for port in PORTS),
            "runtime endpoint closed during configuration",
        )
    print("controller and forwarding smoke: PASS")


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: test_controller.py CONTROLLER BMV2_JSON P4INFO")
    require(os.geteuid() == 0, "controller integration test must run as root")

    controller = Path(sys.argv[1]).resolve()
    device_config = Path(sys.argv[2]).resolve()
    p4info = Path(sys.argv[3]).resolve()
    for path in (controller, device_config, p4info):
        require(path.is_file(), f"required artifact missing: {path}")

    with handle_termination():
        run_test(controller, device_config, p4info)


if __name__ == "__main__":
    main()
