"""Our package repository: signed as pkg(8) expects, and refused as soon as one piece is altered."""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("pkgrepo", os.path.join(ROOT, "tools", "pkgrepo.py"))
pkgrepo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkgrepo)


def new_key():
    key = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                         capture_output=True, check=True).stdout
    pub = subprocess.run(["openssl", "pkey", "-pubout"], input=key, capture_output=True, check=True).stdout
    return key, hashlib.sha256(pub).hexdigest()


@unittest.skipUnless(shutil.which("zstd") and shutil.which("openssl"), "needs zstd and openssl")
class Repository(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key, cls.fp = new_key()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.src, self.dst = os.path.join(tmp.name, "src"), os.path.join(tmp.name, "out", "repo")
        os.makedirs(os.path.join(self.src, "All"))
        self.catalogue("All/os-kashef-1.0.pkg")
        for meta in ("meta", "meta.conf"):
            with open(os.path.join(self.src, meta), "w", encoding="utf-8") as fh:
                fh.write("version = 2;\n")

    def catalogue(self, path):
        body = b"package"
        with open(os.path.join(self.src, "All", "os-kashef-1.0.pkg"), "wb") as fh:
            fh.write(body)
        item = {"name": "os-kashef", "path": path, "sum": pkgrepo.package_sum(body), "pkgsize": len(body)}
        pkgrepo.write_archive(os.path.join(self.src, "packagesite.pkg"),
                              [("packagesite.yaml", json.dumps(item).encode() + b"\n")])
        pkgrepo.write_archive(os.path.join(self.src, "data.pkg"),
                              [("data", json.dumps({"groups": [], "packages": [item]}).encode())])

    def build(self):
        return pkgrepo.build(self.src, self.dst, self.key, self.fp)

    def refused(self):
        with self.assertRaises(pkgrepo.RepoError):
            pkgrepo.verify(self.dst, self.fp)

    def test_sign_then_verify(self):
        self.assertEqual(["All/os-kashef-1.0.pkg"], self.build())
        self.assertEqual(["All/os-kashef-1.0.pkg"], pkgrepo.verify(self.dst, self.fp))

    def test_private_key_never_in_the_output(self):
        self.build()
        for archive in pkgrepo.CATALOGUES:
            for content in pkgrepo.read_archive(os.path.join(self.dst, archive)).values():
                self.assertNotIn(b"PRIVATE", content)

    def test_altered_package_refused(self):
        self.build()
        with open(os.path.join(self.dst, "All", "os-kashef-1.0.pkg"), "wb") as fh:
            fh.write(b"pAckage")
        self.refused()

    def test_altered_catalogue_refused(self):
        self.build()
        for archive, name in pkgrepo.CATALOGUES.items():
            with self.subTest(archive):
                path = os.path.join(self.dst, archive)
                with open(path, "rb") as fh:
                    good = fh.read()
                entries = pkgrepo.read_archive(path)
                entries[name] += b" "
                pkgrepo.write_archive(path, entries.items())
                self.refused()
                with open(path, "wb") as fh:
                    fh.write(good)

    def test_unsigned_catalogue_refused(self):
        self.build()
        shutil.copyfile(os.path.join(self.src, "data.pkg"), os.path.join(self.dst, "data.pkg"))
        self.refused()

    def test_another_key_refused_and_nothing_written(self):
        other, _ = new_key()
        with self.assertRaises(pkgrepo.RepoError):
            pkgrepo.build(self.src, self.dst, other, self.fp)
        self.assertFalse(os.path.exists(self.dst))

    def test_package_path_outside_all_refused(self):
        self.catalogue("All/../../evil.pkg")
        with self.assertRaises(pkgrepo.RepoError):
            self.build()
        self.assertFalse(os.path.exists(self.dst))


class Published(unittest.TestCase):
    """What an administrator copies to the firewall."""

    def test_same_fingerprint_in_the_docs(self):
        fp = pkgrepo.trusted_fingerprint()
        for doc in ("README.md", "README.en.md", "docs/ADMINISTRATION.md", "docs/ADMINISTRATION.en.md"):
            with open(os.path.join(ROOT, doc), encoding="utf-8") as fh:
                self.assertIn(fp, fh.read(), doc)

    def test_repository_signed_https_and_below_opnsense(self):
        with open(os.path.join(ROOT, "pkgrepo", "convergent.conf"), encoding="utf-8") as fh:
            conf = fh.read()
        self.assertRegex(conf, r'url: "https://')
        self.assertIn('signature_type: "fingerprints"', conf)
        self.assertLess(int(re.search(r"priority: (\d+)", conf).group(1)), 11)  # OPNsense's own repository is 11


if __name__ == "__main__":
    unittest.main()
