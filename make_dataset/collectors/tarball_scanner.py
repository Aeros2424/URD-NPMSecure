# Static scan of npm tarballs.
#
# Nothing in here installs or runs package code. Tarballs are downloaded
# straight from the registry, checked against their published hashes, and
# only then read as plain text, in memory. No package file is ever
# written to disk.
import base64
import contextlib
import gzip  # loaded now so that nothing is imported in the middle of a scan
import hashlib
import io
import json
import os
import re
import sys
import tarfile

import requests

from synthetic import generate as synthetic

# Scan results are saved here so tarballs are not downloaded twice.
CACHE_DIR = "cache"

# Tarballs are only ever downloaded from the npm registry itself.
REGISTRY_PREFIX = "https://registry.npmjs.org/"

JS_EXTENSIONS = (".js", ".mjs", ".cjs")

# Size limits, so a hostile tarball cannot use up all the memory.
MAX_TARBALL_BYTES = 100 * 1024 * 1024
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_UNPACKED_BYTES = 300 * 1024 * 1024

# Modules and globals that mean "this code can talk to the network".
_NETWORK_MODULES = (
    "https?|http2|net|tls|dns|dgram|"
    "axios|node-fetch|got|request|undici|superagent|ws"
)

# One regular expression per output column.
PATTERNS = {
    "uses_child_process": re.compile(r"child_process"),
    "uses_eval": re.compile(r"\beval\s*\(|\bnew\s+Function\s*\("),
    "uses_network": re.compile(
        r"""(?:require\s*\(\s*|\bfrom\s+|\bimport\s*\(?\s*)['"`](?:node:)?(?:"""
        + _NETWORK_MODULES
        + r""")['"`]"""
        r"|\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b"
    ),
    "reads_env_or_secrets": re.compile(
        r"process\.env\b"
        r"|\.ssh\b|\bid_rsa\b|\bid_ed25519\b"
        r"|\.npmrc\b"
        r"""|['"`/\\]\.env\b"""
        # Common crypto wallet files and folders.
        r"|wallet\.dat|\.bitcoin\b|\.ethereum\b|\.electrum\b"
        r"|solana[/\\]id\.json|\bkeystore\b|Exodus|MetaMask",
    ),
}

# Used when a tarball could not be scanned.
NOT_SCANNED = {column: None for column in PATTERNS}


# --- Safety guard ----------------------------------------------------------
# While package content is being read, Python itself is told to refuse
# anything that could put that content on disk or run it. Scanning needs
# none of these actions, so if one is attempted it is a bug and the run
# stops with an error instead of carrying on.

# A forbidden action was attempted while handling package content.
class ScanSafetyError(RuntimeError):
    pass


# Exact action names reported by Python (see sys.addaudithook).
_BLOCKED_ACTIONS = {
    # touching the disk
    "open", "os.mkdir", "os.rename", "os.remove", "os.rmdir",
    "os.symlink", "os.link", "os.truncate", "os.chmod",
    # running something
    "os.system", "os.fork", "os.posix_spawn", "exec", "compile", "import",
    # talking to the network
    "socket.connect",
}
# Whole families of actions, matched by the start of the name.
_BLOCKED_FAMILIES = (
    "subprocess.", "os.exec", "os.spawn", "os.startfile",
    "shutil.", "tempfile.", "ctypes.",
)

_guard_active = False


# Stop the run if a forbidden action happens while a tarball is open.
#
# Python calls this for every sensitive action (opening a file,
# starting a program, importing code). While the guard is on, any of
# those means package content is about to leave memory or be run, so
# it raises instead of letting the action go ahead.
def _safety_hook(action, _args):
    if not _guard_active:
        return
    if action in _BLOCKED_ACTIONS or action.startswith(_BLOCKED_FAMILIES):
        raise ScanSafetyError(
            f"Blocked '{action}' while package content was being scanned. "
            "Package files must only be read as text, in memory."
        )


# A hook cannot be removed once added, so it stays for the whole run.
sys.addaudithook(_safety_hook)


# Refuse disk, process and network actions inside the with-block.
@contextlib.contextmanager
def package_content_guard():
    global _guard_active
    _guard_active = True
    try:
        yield
    finally:
        _guard_active = False


# Download a tarball into memory. Returns None on any problem.
def download_tarball(url):
    # Synthetic tarballs are generated in memory, nothing is downloaded.
    if url and url.startswith(synthetic.URL_PREFIX):
        return synthetic.get_tarball(url)

    if not url or not url.startswith(REGISTRY_PREFIX):
        return None
    try:
        resp = requests.get(url, timeout=60)
        resp.raise_for_status()
    except requests.RequestException:
        return None
    if len(resp.content) > MAX_TARBALL_BYTES:
        return None
    return resp.content


# Check the downloaded bytes against the hashes npm published.
#
# Every hash that is present must match, and at least one must be
# present, otherwise the tarball is not trusted.
def verify_tarball(data, integrity, shasum):
    checked = False

    if shasum:
        if hashlib.sha1(data).hexdigest() != shasum.lower():
            return False
        checked = True

    # integrity looks like "sha512-<base64 hash>".
    for part in (integrity or "").split():
        algorithm, _, expected = part.partition("-")
        if algorithm not in ("sha1", "sha256", "sha384", "sha512"):
            continue
        actual = base64.b64encode(hashlib.new(algorithm, data).digest()).decode()
        if actual != expected:
            return False
        checked = True

    return checked


# Search the JavaScript files inside a tarball for each pattern.
#
# The tarball is read entirely in memory. No file from the package is
# ever written to disk, so nothing can be run by accident, nothing can
# be written outside a folder, and antivirus has nothing to lock.
# Symlinks, hard links and device entries are skipped.
# Returns {column: True/False}, or None if the tarball is too big or
# unreadable.
def scan_js_files(data):
    found = {column: False for column in PATTERNS}
    total = 0
    try:
        # Everything that touches package content happens inside the guard.
        with package_content_guard(), \
                tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                if not member.name.lower().endswith(JS_EXTENSIONS):
                    continue
                if member.size > MAX_FILE_BYTES:
                    return None
                total += member.size
                if total > MAX_UNPACKED_BYTES:
                    return None

                # The file content is only ever treated as text.
                text = tar.extractfile(member).read().decode("utf-8", errors="replace")
                for column, pattern in PATTERNS.items():
                    if not found[column] and pattern.search(text):
                        found[column] = True
    except (tarfile.TarError, OSError, EOFError):
        return None
    return found


# Download, verify and scan one tarball.
#
# Returns {column: True/False}, or None if any step failed.
def scan_tarball(url, integrity, shasum):
    data = download_tarball(url)
    if data is None:
        return None
    if not verify_tarball(data, integrity, shasum):
        return None
    return scan_js_files(data)


# Add the scan columns to every row of one package.
def scan_package(name, rows):
    path = os.path.join(CACHE_DIR, f"scan_{name}.json")
    try:
        with open(path) as f:
            cache = json.load(f)
    except FileNotFoundError:
        cache = {}

    failed = []
    try:
        for done, row in enumerate(rows, start=1):
            # Versions removed from the registry have nothing to download.
            if not row["tarball"]:
                row.update(NOT_SCANNED)
                continue

            # The hash is part of the key, so a changed tarball is rescanned.
            key = f"{row['version']}|{row['shasum']}"
            if key not in cache:
                result = scan_tarball(row["tarball"], row["integrity"], row["shasum"])
                if result is None:
                    failed.append(row["version"])
                    row.update(NOT_SCANNED)
                    continue
                cache[key] = result
                if done % 25 == 0:
                    print(f"  scanned {done}/{len(rows)} versions of {name}")
            row.update(cache[key])
    finally:
        # Save what we have even if the run is interrupted.
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(path, "w") as f:
            json.dump(cache, f)

    if failed:
        print(f"{name}: could not scan {', '.join(failed)}")
