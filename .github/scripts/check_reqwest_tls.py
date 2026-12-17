"""Keep production reqwest clients on Rustls with Mozilla roots on every target."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ["-p", "yagna", "-p", "ya-exe-unit", "-p", "ya-erc20-driver"]
FEATURES = ["--features", "require-consent,static-openssl"]

FORBIDDEN = {
    "default-tls", "native-tls", "native-tls-alpn", "native-tls-vendored",
    "native-tls-no-alpn", "rustls", "rustls-tls-native-roots",
    "rustls-tls-native-roots-no-provider",
}

# reqwest 0.13 has no feature that builds Mozilla's roots in: the caller hands
# the client its TLS configuration. golem-p2p and iroh do so with iroh's
# `CaTlsConfig` (ya-net passes the embedded Mozilla roots, which is also its
# default) and n0-dns-resolver with the webpki-roots crate. No other crate
# may use that reqwest.
PRECONFIGURED_TLS = {"golem-p2p", "iroh", "iroh-relay", "n0-dns-resolver"}


def tree(version, *extra):
    return subprocess.check_output(
        [
            "cargo", "tree", "--locked", *PACKAGES, *FEATURES,
            "--edges", "normal,build", "--target", "all",
            "--invert", f"reqwest@{version}", "--prefix", "none", *extra,
        ],
        cwd=ROOT,
        text=True,
    ).splitlines()


def versions():
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            cwd=ROOT,
            text=True,
        )
    )
    return sorted(p["version"] for p in metadata["packages"] if p["name"] == "reqwest")


def main():
    checked = 0
    for version in versions():
        clients = [
            line for line in tree(version, "--format", "{p}|{f}")
            if line.startswith("reqwest v")
        ]
        for client in clients:
            package, enabled = client.split("|", 1)
            features = set(enabled.split(","))
            forbidden = features & FORBIDDEN
            if forbidden:
                raise SystemExit(f"Unexpected TLS configuration for {package}: {enabled}")
            if "rustls-tls-webpki-roots" in features:
                print(f"{package}: Rustls with Mozilla roots; no native TLS or native roots")
            else:
                users = {
                    line.split()[0]
                    for line in tree(version, "--depth", "1", "--format", "{p}")[1:]
                    if line.strip()
                }
                unexpected = users - PRECONFIGURED_TLS
                if "rustls-no-provider" not in features or unexpected:
                    raise SystemExit(
                        f"Unexpected TLS configuration for {package}: {enabled}"
                        f" (used by {', '.join(sorted(users))})"
                    )
                print(
                    f"{package}: Rustls configured by its users"
                    f" ({', '.join(sorted(users))}); no native TLS"
                )
            checked += 1
    if not checked:
        raise SystemExit("No production reqwest dependency found")


if __name__ == "__main__":
    main()
