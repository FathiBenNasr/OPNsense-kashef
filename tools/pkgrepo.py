#!/usr/bin/env python3
"""Signs the pkg(8) catalogue of our own OPNsense package repository, away from the build host.

`pkg repo <dir>` runs on the FreeBSD build host and writes an UNSIGNED catalogue; this tool adds the signature pkg
expects in "fingerprints" mode (<name>.sig and <name>.pub inside data.pkg and packagesite.pkg). The private key comes
on standard input (from Vault) and is never written to a file:

    vault kv get -field=private_key <key-path> | python3 tools/pkgrepo.py sign UNSIGNED OUT
    python3 tools/pkgrepo.py verify OUT

`verify` checks every signature against the fingerprint published in pkgrepo/, and every package against the catalogue.
pkg knows RSA, ECDSA and EdDSA only: no post-quantum signature is possible here yet (docs/adr/0002).
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FINGERPRINT = os.path.join(ROOT, "pkgrepo", "convergent.fingerprint")
CATALOGUES = {"data.pkg": "data", "packagesite.pkg": "packagesite.yaml"}
BASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769"


class RepoError(Exception):
    pass


def run(args, data=None):
    res = subprocess.run(args, input=data, capture_output=True, check=False)
    if res.returncode:
        raise RepoError(f"{args[0]} {args[1]}: failed")  # never echo stderr: the key is on stdin
    return res.stdout


def trusted_fingerprint(path=FINGERPRINT):
    with open(path, encoding="utf-8") as fh:
        found = re.search(r'^fingerprint: "([0-9a-f]{64})"$', fh.read(), re.M)
    if not found:
        raise RepoError("no fingerprint in " + path)
    return found.group(1)


def read_archive(path):
    with open(path, "rb") as fh:
        raw = run(["zstd", "-dcq"], fh.read())
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}


def write_archive(path, entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, content in entries:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uname, info.gname = len(content), 0o644, "root", "wheel"
            tar.addfile(info, io.BytesIO(content))
    with open(path, "wb") as fh:
        fh.write(run(["zstd", "-cq", "-19"], buf.getvalue()))


def signed_text(content):
    """What pkg signs: the hexadecimal SHA-256 of the catalogue, itself hashed by the RSA signature."""
    return hashlib.sha256(content).hexdigest().encode()


def sign(content, key):
    with tempfile.NamedTemporaryFile() as fh:
        fh.write(signed_text(content))
        fh.flush()
        return run(["openssl", "dgst", "-sha256", "-sign", "/dev/stdin", fh.name], key)


def check_signature(content, sig, pub):
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in (("sig", sig), ("pub", pub)):
            with open(os.path.join(tmp, name), "wb") as fh:
                fh.write(data)
        run(["openssl", "dgst", "-sha256", "-verify", os.path.join(tmp, "pub"),
             "-signature", os.path.join(tmp, "sig")], signed_text(content))


def packages(files):
    """The packages of the catalogue, as (path, checksum, size); both catalogues must tell the same story."""
    site = [json.loads(line) for line in files["packagesite.pkg"]["packagesite.yaml"].splitlines() if line.strip()]
    data = json.loads(files["data.pkg"]["data"])["packages"]
    lists = [sorted((p["path"], p["sum"], p["pkgsize"]) for p in src) for src in (site, data)]
    if lists[0] != lists[1] or not lists[0]:
        raise RepoError("data.pkg and packagesite.pkg list different packages, or none")
    return lists[0]


def package_sum(content):
    """pkg's checksum of a package: "2$" then BLAKE2b-512 in pkg's own base 32 (five bits at a time, lowest first)."""
    number = int.from_bytes(hashlib.blake2b(content).digest(), "little")
    return "2$" + "".join(BASE32[number >> shift & 31] for shift in range(0, 512, 5))


def check_packages(folder, files):
    for path, digest, size in packages(files):
        if not re.fullmatch(r"All/[A-Za-z0-9._,+~-]+\.pkg", path):
            raise RepoError("unexpected package path: " + path)
        with open(os.path.join(folder, path), "rb") as fh:
            content = fh.read()
        if len(content) != size or package_sum(content) != digest:
            raise RepoError("package does not match the catalogue: " + path)


def verify(folder, fingerprint=None):
    fingerprint = fingerprint or trusted_fingerprint()
    files = {}
    for archive, name in CATALOGUES.items():
        files[archive] = entries = read_archive(os.path.join(folder, archive))
        if set(entries) != {name, name_sig(name), name_pub(name)}:
            raise RepoError(archive + ": not signed, or unexpected content")
        if hashlib.sha256(entries[name_pub(name)]).hexdigest() != fingerprint:
            raise RepoError(archive + ": signed by another key")
        check_signature(entries[name], entries[name_sig(name)], entries[name_pub(name)])
    check_packages(folder, files)
    return [p[0] for p in packages(files)]


def name_sig(name):
    return name + ".sig"


def name_pub(name):
    return name + ".pub"


def build(src, dst, key, fingerprint=None):
    """Signs `src` into the new folder `dst`; `dst` only appears once everything has been verified."""
    fingerprint = fingerprint or trusted_fingerprint()
    if os.path.exists(dst):
        raise RepoError(dst + " already exists")
    pub = run(["openssl", "pkey", "-in", "/dev/stdin", "-pubout"], key)
    if hashlib.sha256(pub).hexdigest() != fingerprint:
        raise RepoError("this key is not the one of the published fingerprint")
    files = {archive: read_archive(os.path.join(src, archive)) for archive in CATALOGUES}
    check_packages(src, files)
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".pkgrepo-", dir=os.path.dirname(os.path.abspath(dst)))
    try:
        os.mkdir(os.path.join(tmp, "All"))
        for path, _, _ in packages(files):
            shutil.copyfile(os.path.join(src, path), os.path.join(tmp, path))
        for meta in ("meta", "meta.conf"):
            shutil.copyfile(os.path.join(src, meta), os.path.join(tmp, meta))
        for archive, name in CATALOGUES.items():
            content = files[archive][name]
            write_archive(os.path.join(tmp, archive),
                          [(name_sig(name), sign(content, key)), (name_pub(name), pub), (name, content)])
        names = verify(tmp, fingerprint)
        os.chmod(tmp, 0o755)
        os.rename(tmp, dst)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return names


def main(argv):
    try:
        if len(argv) == 4 and argv[1] == "sign":
            names = build(argv[2], argv[3], sys.stdin.buffer.read())
        elif len(argv) == 3 and argv[1] == "verify":
            names = verify(argv[2])
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (RepoError, OSError, ValueError, KeyError, tarfile.TarError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print("verified: " + ", ".join(names))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
