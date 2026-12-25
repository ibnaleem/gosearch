#!/usr/bin/env python3
"""Build, check and drive the real gosearch binary, and keep the evidence.

  verify.py build
  verify.py doctor
  verify.py run --label NAME [--allow HOST ...|--allow-all] [--data FILE]
                [--keep-env VAR ...] -- <gosearch args>
  verify.py cleanup

`run` starts gosearch in a throwaway directory holding a copy of data.json,
behind a proxy that lives only for that run and reaches only allowed hosts.
"""
import argparse
import datetime
import os
import pathlib
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import threading

REPO = pathlib.Path(__file__).resolve().parents[4]
WORK = REPO / "tmp" / "verify-gosearch"  # tmp is gitignored
BINARY = WORK / "bin" / "gosearch"
SCRATCH = WORK / "scratch"
EVIDENCE = WORK / "evidence"
RUN_LIMIT_SECONDS = 600


class AllowlistProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, allowed, allow_all):
        super().__init__(("127.0.0.1", 0), ProxyHandler)
        self.allowed = {host.lower() for host in allowed}
        self.allow_all = allow_all
        self.log = []


class ProxyHandler(socketserver.StreamRequestHandler):
    def handle(self):
        parts = self.rfile.readline(65536).decode("latin-1").split()
        if len(parts) < 2:
            return
        while self.rfile.readline(65536) not in (b"\r\n", b"\n", b""):
            pass
        method, target = parts[:2]
        host, _, port = target.rpartition(":")
        # ponytail: CONNECT (https) only; plain-http targets are always denied
        permitted = method == "CONNECT" and (
            self.server.allow_all or host.lower() in self.server.allowed)
        self.server.log.append(f"{'ALLOW' if permitted else 'DENY'} {method} {target}")
        if not permitted:
            # a 403 to a plain-http GET would read as the site's own "not found"
            # answer, so only CONNECT gets one; anything else is just dropped
            if method == "CONNECT":
                self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        try:
            upstream = socket.create_connection((host, int(port)), timeout=15)
        except OSError as error:
            self.server.log.append(f"ERROR {target} {error}")
            self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        with upstream:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            self.tunnel(upstream)

    def tunnel(self, upstream):
        peers = {self.connection: upstream, upstream: self.connection}
        try:
            while True:
                for source in select.select(list(peers), [], [], 60)[0] or [None]:
                    chunk = source.recv(65536) if source else b""
                    if not chunk:
                        return
                    peers[source].sendall(chunk)
        except OSError:
            return


def build(_):
    BINARY.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["go", "build", "-o", str(BINARY), "."], cwd=REPO, check=True)
    print(f"built {BINARY}")


def doctor(_):
    """Read-only: is the built binary present, current and runnable?"""
    if not BINARY.exists():
        sys.exit("FAIL binary missing: run build")
    built = BINARY.stat().st_mtime
    sources = [REPO / "main.go", REPO / "run.go", REPO / "go.mod", REPO / "go.sum",
               *(REPO / "internal").rglob("*.go")]
    stale = [str(p.relative_to(REPO)) for p in sources
             if not p.name.endswith("_test.go") and p.stat().st_mtime > built]
    if stale:
        sys.exit(f"FAIL binary older than {', '.join(stale)}: run build")
    usage = subprocess.run([str(BINARY), "-h"], capture_output=True, text=True, timeout=10)
    if usage.returncode != 0 or not usage.stdout.startswith("Usage: gosearch"):
        sys.exit(f"FAIL -h exited {usage.returncode}: {usage.stdout}{usage.stderr}")
    print(f"OK {BINARY} is current and runs")


def run(options):
    if not BINARY.exists():
        sys.exit("binary missing: run build")
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    evidence = EVIDENCE / f"{stamp}-{options.label}"
    cwd = SCRATCH / evidence.name
    evidence.mkdir(parents=True, mode=0o700)
    cwd.mkdir(parents=True)
    shutil.copy(options.data, cwd / "data.json")

    proxy = AllowlistProxy(options.allow, options.allow_all)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{proxy.server_address[1]}"
    # nothing else is inherited, so API keys in the caller's shell stay unused
    environment = {"HTTPS_PROXY": address, "HTTP_PROXY": address}
    for name in ("HOME", "PATH", "TERM", *options.keep_env):
        if name in os.environ:
            environment[name] = os.environ[name]

    try:
        with open(evidence / "stdout.txt", "wb") as out, open(evidence / "stderr.txt", "wb") as err:
            try:
                code = subprocess.run([str(BINARY), *options.args], cwd=cwd, env=environment,
                                      stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                      timeout=RUN_LIMIT_SECONDS).returncode
            except subprocess.TimeoutExpired:
                code = f"killed after {RUN_LIMIT_SECONDS}s"
    finally:
        proxy.shutdown()
        proxy.server_close()
        (evidence / "proxy.log").write_text("\n".join(proxy.log) + "\n")
        shutil.copytree(cwd, evidence / "cwd")
        shutil.rmtree(cwd)

    (evidence / "exit.txt").write_text(f"{code}\n")
    key_flags = ("bd", "breach-directory")
    shown = ["<redacted>" if previous.lstrip("-") in key_flags
             or argument.lstrip("-").startswith(tuple(f"{flag}=" for flag in key_flags))
             else argument
             for previous, argument in zip(["", *options.args], options.args)]
    (evidence / "command.txt").write_text(f"gosearch {' '.join(shown)}\n")
    print(f"exit={code}\nevidence={evidence}")


def cleanup(_):
    shutil.rmtree(BINARY.parent, ignore_errors=True)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    print(f"removed binary and scratch; evidence kept in {EVIDENCE}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    for command in (build, doctor, cleanup):
        commands.add_parser(command.__name__).set_defaults(call=command)
    runner = commands.add_parser("run")
    runner.set_defaults(call=run)
    runner.add_argument("--label", required=True)
    runner.add_argument("--allow", action="append", default=[], metavar="HOST")
    runner.add_argument("--allow-all", action="store_true")
    runner.add_argument("--data", type=pathlib.Path, default=REPO / "data.json")
    runner.add_argument("--keep-env", action="append", default=[], metavar="VAR")
    runner.add_argument("args", nargs="*")
    options = parser.parse_args()
    options.call(options)


if __name__ == "__main__":
    main()
