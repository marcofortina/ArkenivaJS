# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

"""Exercise real tar archives, including hostile headers and misleading metadata."""

import io
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from package_contents import ROOT, check_npm_pack, create_evidence, inspect_archive, workspace_versions


class PackageContentsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="arkenivajs-package-check-")
        self.addCleanup(self.temporary.cleanup)
        self.location = Path(self.temporary.name)
        (self.location / "dist").mkdir()
        (self.location / "src").mkdir()
        (self.location / "src/index.ts").write_text("export const answer = 42;\n")
        self.license = (ROOT / "LICENSE").read_bytes()
        self.manifest = {"name": "@arkenivajs/test-fixture", "version": "0.1.0",
                         "type": "module", "license": "AGPL-3.0-or-later", "private": True,
                         "exports": {".": {"types": "./dist/index.d.ts", "import": "./dist/index.js"}},
                         "engines": {"node": "^24.22.1"},
                         "dependencies": {"@arkenivajs/core": "workspace:*"},
                         "files": ["dist", "README.md", "CHANGELOG.md"]}
        self.metadata = {**self.manifest, "dependencies": {"@arkenivajs/core": "0.1.0"}}
        self.entries = {"package/package.json": json.dumps(self.metadata).encode(),
                        "package/LICENSE": self.license, "package/README.md": b"Fixture documentation.\n",
                        "package/CHANGELOG.md": b"Initial synthetic fixture.\n",
                        "package/dist/index.js": b"export const answer = 42;\n",
                        "package/dist/index.d.ts": b"export declare const answer = 42;\n"}
        for path, payload in self.entries.items():
            if path not in {"package/package.json", "package/LICENSE"}:
                (self.location / path.removeprefix("package/")).write_bytes(payload)

    def inspect(self, extra=(), versions=None):
        archive = self.location / "fixture.tgz"
        with tarfile.open(archive, "w:gz") as target:
            for path, payload in self.entries.items():
                member = tarfile.TarInfo(path)
                member.size = len(payload)
                target.addfile(member, io.BytesIO(payload))
            for member, payload in extra:
                target.addfile(member, io.BytesIO(payload))
        return inspect_archive(archive, self.location, self.manifest,
                               versions if versions is not None else {"@arkenivajs/core": "0.1.0"},
                               self.license)

    def update_metadata(self):
        self.entries["package/package.json"] = json.dumps(self.metadata).encode()

    def test_real_archive_reports_exact_files_hashes_and_private_state(self):
        result = self.inspect()
        self.assertEqual(result["name"], self.manifest["name"])
        self.assertTrue(result["private"])
        self.assertEqual(set(result["files"]), set(self.entries))
        self.assertEqual(len(result["sha256"]), 64)

    def test_npm_reads_the_inspected_archive_offline_without_writing_a_package(self):
        package = self.inspect()
        names = set(self.location.iterdir())
        report = check_npm_pack(self.location, [package])
        self.assertEqual(set(self.location.iterdir()), names)
        self.assertEqual(report[0]["name"], package["name"])
        self.assertEqual(report[0]["entryCount"], len(package["files"]))
        self.assertTrue(report[0]["integrity"].startswith("sha512-"))

    def test_npm_must_account_for_every_archive_and_each_file_exactly_once(self):
        package = self.inspect()
        item, = check_npm_pack(self.location, [package])
        first, *rest = item["files"]
        for rows in [
                [], [item, item], [{**item, "name": "@arkenivajs/other"}],
                [{**item, "version": "0.2.0"}], [{**item, "integrity": "sha512-wrong"}],
                [{**item, "entryCount": 1}], [{**item, "unpackedSize": 0}],
                [{**item, "files": rest}], [{**item, "files": [first, first, *rest[1:]]}],
                [{**item, "files": [{**first, "size": first["size"] + 1}, *rest]}]]:
            with self.subTest(count=len(rows)), patch("package_contents.subprocess.check_output",
                                                      return_value=json.dumps(rows).encode()):
                with self.assertRaisesRegex(ValueError, "npm"):
                    check_npm_pack(self.location, [package])
        def mutate_archive(*args, **kwargs):
            with (self.location / package["archive"]).open("ab") as archive:
                archive.write(b"changed")
            return json.dumps([item]).encode()

        with patch("package_contents.subprocess.check_output", side_effect=mutate_archive):
            with self.assertRaisesRegex(ValueError, "archive"):
                check_npm_pack(self.location, [package])
        with patch("package_contents.subprocess.check_output") as npm, self.assertRaisesRegex(ValueError, "archive"):
            check_npm_pack(self.location, [package])
        npm.assert_not_called()

    def test_matching_manifests_still_require_an_explicit_esm_root(self):
        pair = self.metadata["exports"]["."]
        for kind, exports in [
                ("commonjs", {".": pair}), ("module", None), ("module", {}),
                ("module", {"./support": pair}), ("module", {".": pair, "./*": pair}),
                ("module", {".": pair, "internal": pair}),
                ("module", {".": pair, "./%2e%2e/private": pair}),
                ("module", {".": pair, "./../private": pair}),
                ("module", {".": pair, "./internal//file": pair}),
                ("module", {".": pair, "./node_modules/other": pair})]:
            with self.subTest(kind=kind, exports=exports):
                for manifest in (self.metadata, self.manifest):
                    manifest.update(type=kind, exports=exports)
                self.update_metadata()
                with self.assertRaisesRegex(ValueError, "export"):
                    self.inspect()

    def test_export_conditions_must_resolve_to_the_same_compiled_entry(self):
        # Both modules exist. Checking archive membership alone cannot detect crossed pairs.
        (self.location / "src/support.ts").write_text("export const ready = true;\n")
        for suffix, payload in [("js", b"export const ready = true;\n"),
                                ("d.ts", b"export declare const ready = true;\n")]:
            path = "dist/support." + suffix
            (self.location / path).write_bytes(payload)
            self.entries["package/" + path] = payload
        exports = self.metadata["exports"]
        pair = {"types": "./dist/support.d.ts", "import": "./dist/support.js"}
        exports["./support"] = pair
        self.update_metadata()
        self.assertEqual(set(self.inspect()["files"]), set(self.entries))
        for conditions in [
                {"types": pair["import"], "import": pair["types"]},
                {**pair, "types": pair["import"]}, {**pair, "import": pair["types"]},
                {**pair, "import": "./dist/../private.js"},
                {**pair, "types": "./dist/index.d.ts"}, {**pair, "import": 0},
                {"import": pair["import"]}, {**pair, "require": pair["import"]}]:
            with self.subTest(conditions=conditions):
                exports["./support"] = conditions
                self.update_metadata()
                with self.assertRaisesRegex(ValueError, "export"):
                    self.inspect()

    def test_traversal_duplicates_links_and_private_paths_are_rejected_without_extraction(self):
        for name in ["package/../escaped", "/absolute", "package/.env", "package/test/key.pem",
                     "package/dist/index.js", "package/dist/../../escaped", "package\\dist\\key"]:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.inspect([(tarfile.TarInfo(name), b"")])
        for kind in [tarfile.SYMTYPE, tarfile.LNKTYPE]:
            member = tarfile.TarInfo("package/dist/link.js")
            member.type, member.linkname = kind, "/outside"
            with self.assertRaises(ValueError):
                self.inspect([(member, b"")])
        self.assertFalse((self.location / "escaped").exists())

    def test_missing_exports_docs_legal_notices_and_modified_build_bytes_fail(self):
        for name in ["package/dist/index.js", "package/CHANGELOG.md", "package/LICENSE"]:
            with self.subTest(name=name):
                value = self.entries.pop(name)
                with self.assertRaises(ValueError):
                    self.inspect()
                self.entries[name] = value
        for name in ["package/dist/index.js", "package/LICENSE", "package/README.md"]:
            with self.subTest(name=name):
                value = self.entries[name]
                self.entries[name] += b"Altered content.\n"
                with self.assertRaises(ValueError):
                    self.inspect()
                self.entries[name] = value
        self.entries["package/dist/removed.js"] = b"export {};\n"
        (self.location / "dist/removed.js").write_bytes(self.entries["package/dist/removed.js"])
        with self.assertRaisesRegex(ValueError, "stale"):
            self.inspect()

    def test_packed_metadata_cannot_enable_publication_or_hide_dependency_drift(self):
        for field, value in [("private", False), ("license", "UNLICENSED"), ("version", "0.2.0")]:
            original = self.metadata[field]
            self.metadata[field] = value
            self.update_metadata()
            with self.assertRaises(ValueError):
                self.inspect()
            self.metadata[field] = original
        for reference in ["workspace:*", "file:/outside", "0.2.0"]:
            self.metadata["dependencies"] = {"@arkenivajs/core": reference}
            self.update_metadata()
            with self.assertRaises(ValueError):
                self.inspect()
        self.metadata["dependencies"] = {}
        self.update_metadata()
        with self.assertRaises(ValueError):
            self.inspect()

    def test_existing_legal_notices_must_not_disappear_from_the_package(self):
        (self.location / "THIRD_PARTY_NOTICES.md").write_text("Synthetic third-party attribution.\n")
        with self.assertRaisesRegex(ValueError, "legal notices"):
            self.inspect()

    def test_example_and_tooling_workspace_versions_validate_real_packed_development_dependencies(self):
        root = self.location / "workspace"
        root.mkdir()
        entries = {
            "package.json": ("workspace", "0.1.0"),
            "packages/core/package.json": ("@arkenivajs/core", "0.1.0"),
            "examples/postgres/package.json": ("@arkenivajs/example-postgres", "0.2.3"),
            "tools/benchmark/package.json": ("@arkenivajs/benchmark", "0.4.0"),
        }
        for name, (identity, version) in entries.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"name": identity, "version": version}))
        versions = workspace_versions(root)
        self.manifest["devDependencies"] = {
            "@arkenivajs/example-postgres": "workspace:*", "@arkenivajs/benchmark": "workspace:*"}
        self.metadata["devDependencies"] = {
            "@arkenivajs/example-postgres": "0.2.3", "@arkenivajs/benchmark": "0.4.0"}
        self.update_metadata()
        self.assertEqual(set(self.inspect(versions=versions)["files"]), set(self.entries))
        for wrong in ["workspace:*", "0.1.0", "file:/outside"]:
            self.metadata["devDependencies"]["@arkenivajs/example-postgres"] = wrong
            self.update_metadata()
            with self.assertRaisesRegex(ValueError, "workspace dependency"):
                self.inspect(versions=versions)
        self.metadata["devDependencies"]["@arkenivajs/example-postgres"] = "0.2.3"
        self.update_metadata()
        del versions["@arkenivajs/example-postgres"]
        with self.assertRaisesRegex(ValueError, "workspace dependency"):
            self.inspect(versions=versions)

    def test_workspace_version_lookup_rejects_duplicate_names_and_unresolved_versions(self):
        root = self.location / "workspace"
        root.mkdir()
        (root / "package.json").write_text(json.dumps({"name": "workspace", "version": "0.1.0"}))
        path = root / "examples/postgres/package.json"
        path.parent.mkdir(parents=True)
        for name, version in [("workspace", "0.1.0"), ("example", "workspace:*"),
                              ("example", "file:/outside"), ("example", ""), ("example", True)]:
            path.write_text(json.dumps({"name": name, "version": version}))
            with self.assertRaisesRegex(ValueError, "invalid or duplicated"):
                workspace_versions(root)

    def test_evidence_cannot_be_retained_in_git_or_at_a_relative_path(self):
        with self.assertRaisesRegex(ValueError, "absolute"):
            create_evidence(Path("relative"))
        with self.assertRaisesRegex(ValueError, "outside Git"):
            create_evidence(ROOT / "private-package-results")

    def add_ide(self):
        self.manifest["name"] = self.metadata["name"] = "@arkenivajs/graphql"
        self.update_metadata()
        for path in ["browser/ide.ts", "scripts/build-ide.mjs"]:
            target = self.location / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("// Synthetic owned build fixture.\n")
        assets = {"app.js": b"export {};\n", "app.css": b"body { margin: 0; }\n"}
        data = {"format": 1, "files": [{"name": name, "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest()} for name, payload in assets.items()]}
        files = {"dist/ide/assets/" + name: payload for name, payload in assets.items()}
        files.update({"dist/ide/manifest.json": json.dumps(data).encode(),
                      "dist/ide/THIRD_PARTY_NOTICES.txt": b"Synthetic dependency notices.\n",
                      "dist/ide/licenses/fixture@1.0.0/LICENSE": b"Synthetic license fixture.\n"})
        for path, payload in files.items():
            target = self.location / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
            self.entries["package/" + path] = payload
        return data

    def test_graphql_ide_accepts_only_manifest_assets_and_complete_notices(self):
        self.add_ide()
        result = self.inspect()
        self.assertIn("package/dist/ide/assets/app.css", result["files"])
        for name in ["package/dist/ide/assets/app.js", "package/dist/ide/licenses/fixture@1.0.0/LICENSE"]:
            value = self.entries.pop(name)
            with self.assertRaises(ValueError):
                self.inspect()
            self.entries[name] = value

    def test_ide_exception_cannot_apply_to_other_packages_or_unowned_builds(self):
        self.add_ide()
        self.manifest["name"] = self.metadata["name"] = "@arkenivajs/other"
        self.update_metadata()
        with self.assertRaises(ValueError):
            self.inspect()
        self.manifest["name"] = self.metadata["name"] = "@arkenivajs/graphql"
        self.update_metadata()
        (self.location / "browser/ide.ts").unlink()
        with self.assertRaisesRegex(ValueError, "owned build sources"):
            self.inspect()

    def test_graphql_ide_rejects_manifest_drift_traversal_and_extra_chunks(self):
        data = self.add_ide()
        path = self.location / "dist/ide/manifest.json"
        original = path.read_bytes()
        for field, value in [("name", "../outside.js"), ("sha256", "0" * 64), ("bytes", True)]:
            before = data["files"][0][field]
            data["files"][0][field] = value
            path.write_text(json.dumps(data))
            self.entries["package/dist/ide/manifest.json"] = path.read_bytes()
            with self.assertRaises(ValueError):
                self.inspect()
            data["files"][0][field] = before
        path.write_bytes(original)
        self.entries["package/dist/ide/manifest.json"] = original
        extra = self.location / "dist/ide/assets/stale.js"
        extra.write_bytes(b"export {};\n")
        self.entries["package/dist/ide/assets/stale.js"] = extra.read_bytes()
        with self.assertRaisesRegex(ValueError, "stale"):
            self.inspect()

    def test_graphql_ide_retains_private_key_rejection_inside_manifest_assets(self):
        data = self.add_ide()
        payload = b"-----BEGIN " + b"PRIVATE KEY-----\n"
        target = self.location / "dist/ide/assets/app.js"
        target.write_bytes(payload)
        self.entries["package/dist/ide/assets/app.js"] = payload
        data["files"][0].update(bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())
        manifest = json.dumps(data).encode()
        (self.location / "dist/ide/manifest.json").write_bytes(manifest)
        self.entries["package/dist/ide/manifest.json"] = manifest
        with self.assertRaisesRegex(ValueError, "private key"):
            self.inspect()


if __name__ == "__main__":
    unittest.main()
