"""Check the version in this folder, and sign it. It runs in the root of the repository, on the candidate branch.

A version is `update/recipe`, which says how a stick puts it together, and the files that the recipe names. The
result is `update/latest`: the recipe, with a signature. A copy in `update/VERSION` stays there when later versions
come, so that one of them can become the stable one. The key is never written outside the machine that runs this.
"""

import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

UPDATE = Path("update")
MAY_CHANGE = re.compile(r"VERSIONS\.md|licenses/\d{14}\.md|update/(recipe|[0-9a-f]{40})")
MAY_GO = re.compile(r"licenses/\d{14}\.md|update/(\d{14}|[0-9a-f]{40})")
SIGNED = re.compile(r"\d{14}")
OURS = re.compile(r"\b([0-9a-f]{40}) \d+ \d+ (\d+) update$", re.MULTILINE)
FROM = r"update|kept|made|iso \d+|patch \d+|delta|new|cut \d+( \d+)+|rebuild [0-9a-f]{40} \d+ \d+ \d+ update"
LINE = re.compile(rf"(xml|piece|base|made|engine [A-Za-z0-9.]+) [0-9a-f]{{40}} \d+ \d+ \d+ ({FROM})")
WINDOWS = re.compile(r"windows [ -~]{1,100}")
ISO = "https://software-static.download.prss.microsoft.com/"
# Where the fixes of the month come from
PATCH = re.compile(r"patch https://([a-z0-9-]+\.)+(microsoft|windowsupdate)\.com/[A-Za-z0-9._/-]+\.msu")
SHORTEST_SECRET = 60  # letters
# Versions have the number 1, 2, 3 for people, plus this, so that they are higher than the dates of the first ones.
FIRST = 30_000_000_000_000
MOST_AHEAD = 100  # numbers that may be left out, such as those of versions that somebody took back
DER_PRIVATE = bytes.fromhex("302e020100300506032b657004220420")  # what comes before an Ed25519 private key
DER_PUBLIC_SIZE = 12  # and before a public one


def git(*command: str) -> str:
    return subprocess.run(["git", *command], check=True, capture_output=True, text=True).stdout


def need(condition: object, problem: str) -> None:
    if not condition:
        sys.exit(f"::error::{problem}")


def version_of(recipe: str) -> int:
    return int(re.search(r"^version (\d{14})$", recipe, re.MULTILINE)[1])


def check(recipe: str) -> None:
    need(git("rev-parse", "HEAD~1") == git("rev-parse", "origin/nightly"), "it must be one commit after nightly")
    for line in git("diff", "--name-status", "--no-renames", "HEAD~1", "HEAD").splitlines():
        change, name = line.split("\t")
        need((MAY_GO if change == "D" else MAY_CHANGE).fullmatch(name), f"a version does not change {name}")
    modes = {line.split()[0] for line in git("ls-tree", "-r", "HEAD", "update").splitlines()}
    need(modes == {"100644"}, "there is something that is not a plain file")

    lines = recipe.splitlines()
    need(lines[0] in ("bare-nt update 1", "bare-nt update 2"), "the recipe has a format that nobody knows")
    need(lines[2].startswith(f"iso {ISO}"), "the ISO is not from Microsoft")
    need(re.fullmatch(r"version \d{14}", lines[1]), "the recipe has no version")
    start = 3
    if lines[0].endswith("2"):  # with Microsoft's fixes of the month
        need(PATCH.fullmatch(lines[3]) and WINDOWS.fullmatch(lines[4]), "the fixes are not from Microsoft")
        start = 5
    for line in lines[start:]:
        need(LINE.fullmatch(line), f"the recipe has a bad line: {line}")

    latest = UPDATE / "latest"
    before = latest.read_text() if latest.exists() else ""
    last = max(version_of(before) if before else 0, FIRST)
    need(version_of(recipe) > last, "it is not newer than the last one")
    need(version_of(recipe) <= last + MOST_AHEAD, "its number is too high, and no lower one could come after it")

    sizes = {name: int(size) for name, size in OURS.findall(recipe)}
    files = {path.name: path.stat().st_size for path in UPDATE.iterdir() if path.name not in ("latest", "recipe")}
    signed = {name for name in files if SIGNED.fullmatch(name)}
    for name, size in sizes.items():
        need(files.get(name) == size, f"{name} is missing or has another size")
    named = {name for version in signed for name, _ in OURS.findall((UPDATE / version).read_text())}
    need(named <= files.keys(), "a version that stays has lost a file")
    extra = files.keys() - signed - named - sizes.keys()
    need(not extra, f"no recipe names these files: {sorted(extra)}")


def openssl(*command: str | Path) -> bytes:
    return subprocess.run(["openssl", *command], check=True, capture_output=True).stdout


def sign(recipe: str, secret: str) -> tuple[str, str]:
    """The signature, and the public half of the key, which comes out of the secret and is always the same."""
    seed = hashlib.scrypt(secret.encode(), salt=b"bare-nt updates", n=1 << 16, r=8, p=1, maxmem=1 << 27, dklen=32)
    with tempfile.TemporaryDirectory() as folder:
        key, text = Path(folder, "key"), Path(folder, "text")
        key.touch(mode=0o600)
        key.write_bytes(DER_PRIVATE + seed)
        text.write_text(recipe)
        public = openssl("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER")[DER_PUBLIC_SIZE:]
        command = ["pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", key, "-in", text]
        return openssl(*command).hex(), public.hex()


def main() -> None:
    secret = os.environ["SIGNING_SECRET"].strip()
    need(len(secret) >= SHORTEST_SECRET and len(set(secret)) > 20, "SIGNING_SECRET is missing or too simple")
    if sys.argv[1:] == ["key"]:  # what images need to accept versions; asking for it signs nothing
        print(f"the public key is {sign('nothing', secret)[1]}")
        return
    unsigned = UPDATE / "recipe"
    recipe = unsigned.read_text()
    check(recipe)
    signature, public = sign(recipe, secret)
    for name in "latest", str(version_of(recipe)):
        (UPDATE / name).write_text(f"{signature}\n{recipe}")
    unsigned.unlink()
    print(f"signed version {version_of(recipe)} with the key {public}")


if __name__ == "__main__":
    main()
