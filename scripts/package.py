"""Build reproducible Wireless archives from a single local Git commit."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def archive(source, binary, dest, timestamp):
    files = [binary, source / "README.md", source / "CHANGELOG.md"]
    for folder in ("docs", "examples", "development"):
        files.extend(sorted(p for p in (source / folder).glob("*.md")))
    files.extend(sorted((source / "examples").glob("*.yml")))
    files.extend(sorted((source / "docs").glob("inspect-*.json")))
    for pattern in ("*.service", "*.plist", "*.env.example"):
        files.extend(sorted((source / "examples").glob(pattern)))

    with dest.open("wb") as out, gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0) as gz:
        with tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as tar:
            for path in files:
                name = "wireless" if path == binary else path.relative_to(source).as_posix()
                entry = tarfile.TarInfo("./" + name)
                entry.mode = 0o755 if path == binary else 0o644
                entry.size = path.stat().st_size
                entry.mtime = timestamp
                with path.open("rb") as stream:
                    tar.addfile(entry, stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="release tag or release candidate, e.g. v0.18.0-rc.1")
    parser.add_argument("--ref", default="HEAD", help="Git commit to package (default HEAD)")
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?", args.version):
        parser.error("expected vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N")

    os.chdir(git("rev-parse", "--show-toplevel"))
    commit = git("rev-parse", "--verify", "--end-of-options", args.ref + "^{commit}")
    timestamp = int(git("show", "-s", "--format=%ct", commit))
    dest = Path("dist") / args.version
    if dest.exists():
        parser.error(f"{dest} already exists")
    dest.parent.mkdir(exist_ok=True)
    print(f"Packaging {args.version} from {commit}", flush=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp).resolve()
        source, assets = work / "src", work / "assets"
        source.mkdir()
        assets.mkdir()
        # Only tracked files from this commit enter the build.
        with tempfile.TemporaryFile() as tree:
            subprocess.run(["git", "archive", "--format=tar", commit], stdout=tree, check=True)
            tree.seek(0)
            subprocess.run(["tar", "-xf", "-", "-C", str(source)], stdin=tree, check=True)
        sums = []
        binary = work / "wireless"
        flags = "-s -w -X github.com/gatework/netops/v2/cli.releaseVersion=" + args.version
        for system, arch in (("darwin", "arm64"), ("linux", "amd64")):
            env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=readonly", GOTOOLCHAIN="local",
                       CGO_ENABLED="0", GOOS=system, GOARCH=arch, GOAMD64="v1", GOARM64="v8.0")
            subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", flags,
                            "-o", str(binary), "./cmd/wireless"], cwd=source, env=env, check=True)
            name = f"wireless_{args.version}_{system}_{arch}.tar.gz"
            archive(source, binary, assets / name, timestamp)
            digest = hashlib.sha256((assets / name).read_bytes()).hexdigest()
            sums.append(f"{digest}  {name}\n")
            print(name, flush=True)
        (assets / "SHA256SUMS").write_text("".join(sums), encoding="ascii")
        assets.rename(dest)


if __name__ == "__main__":
    main()
