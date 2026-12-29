"""Build a Windows desktop release using native MSVC or cargo-xwin."""
import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
TARGETS = {
    "x64": "x86_64-win7-windows-msvc",
    "x86": "i686-win7-windows-msvc",
    "arm64": "aarch64-pc-windows-msvc",
}


def win7_sockets(vendor):
    # Cargo path overrides keep the locked graph and the registry cache untouched.
    lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    crates = {}
    for name, release in (("mio", "1.2.4"), ("socket2", "0.6.5"), ("quinn-udp", "0.5.16")):
        package = f"{name}-{release}"
        entry = f'name = "{name}"\nversion = "{release}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        checksum = re.search(re.escape(entry) + r'checksum = "([a-f0-9]{64})"', lock)
        if not checksum:
            raise SystemExit(f"Expected locked {package} for the Win7 socket fix")
        cached = next(cache.glob(f"*/{package}.crate"), None)
        archive = cached.read_bytes() if cached else subprocess.check_output([
            "curl", "-fsS", "--retry", "3", "--max-time", "90", f"https://static.crates.io/crates/{name}/{package}.crate",
        ])
        if hashlib.sha256(archive).hexdigest() != checksum[1]:
            raise SystemExit(f"Checksum mismatch for {package}")
        with tarfile.open(fileobj=BytesIO(archive), mode="r:gz") as crate:
            crate.extractall(vendor)
        crates[name] = vendor / package

    helper = (SCRIPTS / "win7-socket.rs").read_text(encoding="utf-8")
    for name, module, calls in (("mio", "src/sys/windows/net.rs", 1), ("socket2", "src/sys/windows.rs", 2)):
        path = crates[name] / module
        source, count = re.subn(r"syscall!(?=\(\s*WSASocketW\()", "win7_socket!", path.read_text(encoding="utf-8"))
        if count != calls:
            raise SystemExit(f"Unexpected WSASocketW call sites in {crates[name].name}")
        path.write_text(helper + "\n" + source, encoding="utf-8")
    patch = (SCRIPTS / "win7-ecn.patch").read_text(encoding="utf-8")
    subprocess.run(["git", "apply", "--ignore-space-change", "-"], check=True,
                   cwd=crates["quinn-udp"], input=patch.encode("utf-8"),
                   env={**os.environ, "GIT_CEILING_DIRECTORIES": str(vendor.resolve())})
    return "paths=" + json.dumps([root.resolve().as_posix() for root in crates.values()])


def build(arch, xwin):
    target = TARGETS[arch]
    win7 = arch in ("x64", "x86")
    env = os.environ.copy()
    command = ["cargo"]
    if win7:
        command.append("+1.99.0")
        # Ambient flags would replace the static CRT and windows_slim_errors settings.
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        env.pop("RUSTFLAGS", None)
        env["RUSTC_BOOTSTRAP"] = "1"
    if xwin:
        command.append("xwin")
        env.setdefault("XWIN_CROSS_COMPILER", "clang" if arch == "arm64" else "clang-cl")
        if arch == "x86":
            # cargo-xwin may miss the i686 import libraries for the Win7 target on macOS.
            cache = Path.home() / "Library/Caches/cargo-xwin/windows-msvc-sysroot"
            lib = cache / "windows-msvc-sysroot/lib/i686-unknown-windows-msvc"
            if lib.is_dir():
                env.setdefault("LIB", str(lib))

    command.extend(["build", "--locked", "--release", "--features", "gui", "--bin", "varco", "--target", target])
    with tempfile.TemporaryDirectory(prefix="varco-windows-") as work:
        if win7:
            command.extend([
                "-Zbuild-std=std,panic_abort",
                "--config", f'target.{target}.rustflags=["--cfg=windows_slim_errors"]',
                "--config", win7_sockets(Path(work)),
            ])
        subprocess.run(command, cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=TARGETS)
    parser.add_argument("--xwin", action="store_true", help="cross-compile using cargo-xwin")
    args = parser.parse_args()
    build(args.arch, args.xwin)
