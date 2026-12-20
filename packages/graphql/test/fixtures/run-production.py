# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

"""Run real production-policy checks only on an explicitly disposable Linux network."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import socket
from urllib.parse import urlsplit, urlunsplit


def run(shared_benchmark=False):
    if os.environ.get("ARKENIVA_GRAPHQL_DISPOSABLE_NETWORK") != "1":
        raise RuntimeError("Production fixtures require an explicitly disposable VM or CI runner")
    if os.environ.get("ARKENIVA_NATS_DISPOSABLE") != "1":
        raise RuntimeError("Production fixtures require the authenticated disposable NATS broker")
    node = shutil.which("node")
    if not node:
        raise RuntimeError("The selected supported Node runtime is unavailable")
    package = Path(__file__).resolve().parents[2]
    address = "11.0.0.1"

    def present():
        interfaces = json.loads(subprocess.check_output(["ip", "-json", "address", "show"], text=True))
        return any(info.get("local") == address for interface in interfaces for info in interface.get("addr_info", []))

    if present():
        raise RuntimeError("The isolated authority fixture address is already assigned")
    previous_mask = os.umask(0o077)
    closed_endpoint = None
    try:
        with tempfile.TemporaryDirectory(prefix="arkeniva-graphql-production-") as temporary:
            directory = Path(temporary)
            certificate, key = directory / "authority.crt", directory / "authority.key"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=ArkenivaJS isolated production authority",
                "-addext", "subjectAltName=IP:" + address,
                "-keyout", str(key), "-out", str(certificate),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            environment = dict(os.environ, **{
                "ARKENIVA_GRAPHQL_PRODUCTION_FIXTURE": "1",
                "ARKENIVA_GRAPHQL_AUTHORITY_HOST": address,
                "ARKENIVA_GRAPHQL_AUTHORITY_CERT": str(certificate),
                "ARKENIVA_GRAPHQL_AUTHORITY_KEY": str(key),
                "NODE_EXTRA_CA_CERTS": str(certificate),
            })
            if shared_benchmark:
                broker = urlsplit(environment.get("ARKENIVA_NATS_URL", ""))
                if broker.scheme != "tls" or broker.hostname not in ("localhost", "127.0.0.1") or not broker.port:
                    raise RuntimeError("The shared benchmark requires the owned loopback mTLS broker")
                # Reserve a non-listening endpoint so owned services cannot reuse its port.
                closed_endpoint = socket.socket()
                closed_endpoint.bind(("127.0.0.1", 0))
                closed_port = closed_endpoint.getsockname()[1]
                closed = urlunsplit((broker.scheme, broker.netloc.rsplit(":", 1)[0] + ":" + str(closed_port), broker.path, broker.query, broker.fragment))
                environment.update({
                    "ARKENIVA_GRAPHQL_SHARED_CA": str(certificate),
                    "ARKENIVA_GRAPHQL_SHARED_CLOSED_NATS_URL": closed,
                })
            # The address exists only on this disposable machine. No DNS or TLS-policy override is used.
            subprocess.run(["sudo", "-n", "ip", "addr", "add", address + "/32", "dev", "lo"], check=True)
            try:
                if shared_benchmark:
                    source = package.parent.parent
                    test = source / "tools/benchmark/test/graphql-subscription-shared.integration.test.mjs"
                    bounded = shutil.which("timeout")
                    if not bounded:
                        raise RuntimeError("The disposable shared benchmark requires GNU timeout")
                    # Terminate the owned command group before retiring authority material.
                    result = subprocess.run([bounded, "--signal=TERM", "--kill-after=10s", "460s", node, "--test", "--test-concurrency=1", str(test)], cwd=source, env=environment, timeout=480)
                else:
                    tests = sorted((package / "dist-test/integration").glob("nats*.integration.test.js"))
                    tests.append(package / "dist-test/integration/production-subscription.integration.test.js")
                    result = subprocess.run([node, "--test", "--test-reporter=spec", *map(str, tests)], cwd=package, env=environment, timeout=180)
            finally:
                subprocess.run(["sudo", "-n", "ip", "addr", "del", address + "/32", "dev", "lo"], check=True)
                if present():
                    raise RuntimeError("The isolated authority fixture address was not removed")
            return result.returncode
    finally:
        if closed_endpoint:
            closed_endpoint.close()
        os.umask(previous_mask)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shared-benchmark", action="store_true")
    arguments = parser.parse_args()
    raise SystemExit(run(arguments.shared_benchmark))
