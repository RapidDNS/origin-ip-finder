"""Build, unpack and check the six standalone export-stats archives."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tarfile
import tempfile
import zipfile

MODULE = Path(__file__).resolve().parents[1]
GO = os.environ.get("GO_BINARY", "go")
HOST = {"Windows": "windows", "Darwin": "darwin", "Linux": "linux"}.get(platform.system())
ARCH = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(
    platform.machine().lower()
)


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def archive(path, files, binary):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as z:
            for name, data in files.items():
                z.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(path) as z:
            check(z.namelist() == list(files), "Unexpected ZIP contents")
            return {name: z.read(name) for name in files}
    with path.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name == binary else 0o644
                tar.addfile(info, io.BytesIO(data))
    with tarfile.open(path, "r:gz") as tar:
        check(tar.getnames() == list(files), "Unexpected tar contents")
        check(tar.getmember(binary).mode == 0o755, "Missing executable bit")
        return {name: tar.extractfile(name).read() for name in files}


def smoke(root, contents, binary, version):
    for name, data in contents.items():
        dest = root / name
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_bytes(data)
    exe = root / binary
    exe.chmod(0o755)
    got = subprocess.check_output([exe, "--version"], cwd=root, text=True).strip()
    check(got == "export-stats " + version, "Unexpected version " + got)
    args = [exe, "--root", "example.com", "--out", "result", "testdata/example.csv"]
    subprocess.run(args, cwd=root, check=True, stdout=subprocess.PIPE)
    report = root / "result"
    for ext in ("json", "csv", "txt", "html"):
        check((report / ("report." + ext)).stat().st_size > 0, "Missing output " + ext)
    r = json.loads((report / "report.json").read_bytes())
    actual = r["rows"], r["accepted"], r["distinct"]["records"], r["distinct"]["subdomains"], r["distinct"]["ips"]
    check(actual == (11, 8, 6, 3, 2), "Unexpected sample totals")
    print("Native archive passed version and sample checks")


def build(tag, out):
    check(re.fullmatch(r"export-stats-v[0-9]+\.[0-9]+\.[0-9]+", tag), "Expected export-stats-vX.Y.Z")
    version = tag[len("export-stats-"):]
    base = {name: (MODULE / name).read_bytes().replace(b"\r\n", b"\n")
            for name in ["README.md", "README_zh.md", "testdata/example.csv"]}
    base["LICENSE"] = (MODULE.parents[1] / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    out = out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    check(not out.exists(), "Output directory already exists")
    checksums = {}
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        tmp = Path(temp)
        stage = tmp / "packages"
        stage.mkdir()
        for system in ("windows", "linux", "darwin"):
            for arch in ("amd64", "arm64"):
                binary = "export-stats.exe" if system == "windows" else "export-stats"
                extension = "zip" if system == "windows" else "tar.gz"
                path = stage / f"{tag}-{system}-{arch}.{extension}"
                exe = tmp / binary
                env = dict(os.environ, GOOS=system, GOARCH=arch, CGO_ENABLED="0", GOWORK="off")
                args = [GO, "build", "-trimpath", "-buildvcs=false",
                        "-ldflags", "-s -w -X main.version=" + version, "-o", exe, "."]
                subprocess.run(args, env=env, cwd=MODULE, check=True)
                info = subprocess.check_output([GO, "version", "-m", exe], cwd=MODULE, text=True)
                check("GOOS=" + system in info and "GOARCH=" + arch in info, "Unexpected build target")
                files = {binary: exe.read_bytes(), **base}
                payload = archive(path, files, binary)
                check(payload == files, "Archive bytes differ from inputs")
                if (system, arch) == (HOST, ARCH):
                    smoke(tmp / "unpacked", payload, binary, version)
                checksums[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
                print("Verified", path.name, flush=True)
        manifest = "".join(f"{checksums[name]}  {name}\n" for name in sorted(checksums))
        (stage / "SHA256SUMS").write_bytes(manifest.encode("ascii"))
        stage.rename(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.tag, args.output)
