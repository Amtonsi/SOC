"""Exercise the operator workflow and archive integrity without a host, network or large media."""

import contextlib
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ops import advisor, deployment, quickstart
from ops.common import dump, obj, sha
from tools import kit


def digest(data):
    return hashlib.sha256(data).hexdigest()


class KitFixture(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.use = scope.enter_context
        self.output = self.use(contextlib.redirect_stdout(io.StringIO()))
        self.scratch = Path(self.use(tempfile.TemporaryDirectory())).resolve()
        self.root = self.scratch / "SOC"
        self.model = self.root / "advisor"
        self.offline = self.root / "offline"
        self.manifests = self.root / "manifests"
        self.model.mkdir(parents=True)
        self.manifests.mkdir()
        pins = {}
        for name in (advisor.MODEL, advisor.ARCHIVE, *kit.NOTICES):
            data = name.encode()
            (self.model / name).write_bytes(data)
            if name not in kit.NOTICES:
                pins[name] = (len(data), digest(data))
        for module in (advisor, kit):
            self.use(patch.object(module, "PINS", pins))
        for module in (quickstart, kit):
            self.use(patch.object(module, "ROOT", self.root))
        self.use(patch.object(kit, "NOTICES", {n: digest(n.encode()) for n in kit.NOTICES}))

    def offline_kit(self):
        (self.offline / "host").mkdir(parents=True)
        item = self.offline / "host/package.rpm"
        item.write_bytes(b"offline fixture")
        sums = self.offline / "SHA256SUMS"
        sums.write_bytes((sha(item) + "  host/package.rpm\n").encode())
        (self.manifests / "release.json").write_text(
            dump({"offline": {"files": 1, "sha256sums": sha(sums)}}), encoding="utf8"
        )
        (self.root / quickstart.OFFLINE_MARKER).touch()
        return item


class QuickStart(KitFixture):
    def setUp(self):
        super().setUp()
        if os.name == "nt":
            self.use(patch.dict(sys.modules, {"fcntl": Mock()}))
        self.home = self.scratch / "host"
        self.keys = self.home / "secrets"
        self.cert = self.home / "certs/edge-ca.pem"
        self.site = quickstart.template()
        self.site["ports"]["https"] = 8443
        config = self.scratch / "settings.json"
        config.write_text(dump(self.site), encoding="utf8")
        self.args = SimpleNamespace(config=config, media=None, advisor_media=None, preview=False)
        self.portal, self.zabbix = quickstart.gen(), quickstart.gen()
        self.use(patch.object(quickstart, "HOME", self.home))
        self.use(patch.object(quickstart, "KEYS", self.keys))
        self.use(patch.object(quickstart, "CERT", self.cert.parent))
        self.use(patch.object(quickstart, "resources", return_value=(4, 8192)))
        self.use(patch.object(quickstart, "check_site"))
        self.use(patch.object(quickstart, "check_syslog_ports"))
        self.use(patch.object(quickstart, "state", return_value={}))
        self.use(patch.object(quickstart, "portal_password", wraps=quickstart.portal_password))
        self.use(patch.object(quickstart.sys, "stdin", SimpleNamespace(isatty=lambda: True)))
        self.hidden = self.use(patch.object(quickstart.getpass, "getpass", return_value=self.portal))
        self.use(patch.object(quickstart, "gen", return_value=self.zabbix))
        self.use(patch.object(advisor, "enabled", return_value=True))
        self.use(patch.object(advisor, "healthy", return_value=True))
        self.confirm = self.use(patch("builtins.input", return_value="ДА"))
        self.run_host = self.use(patch.object(quickstart, "run", side_effect=self.fake_command))
        self.install = self.use(patch.object(deployment, "install", side_effect=self.capture_install))
        self.use(patch.object(quickstart, "tempfile", SimpleNamespace(TemporaryDirectory=self.private_dir)))
        self.packages = {}

    def private_dir(self, *, dir, prefix):
        self.assertEqual(dir, "/run")
        return tempfile.TemporaryDirectory(dir=self.scratch, prefix=prefix)

    def generate_packages(self):
        def row(name):
            payload = name.encode()
            self.packages[name] = payload
            return {"name": name, "url": "https://packages.wazuh.com/" + name, "sha256": digest(payload)}

        linux = row("agent.rpm")
        linux["key_sha256"] = row("GPG-KEY-WAZUH")["sha256"]
        windows = [row("wazuh-agent-4.13.1-1.msi"), row("wazuh-agent-4.14.12-1.msi")]
        for os_name, items in (("linux", [linux]), ("windows", windows)):
            (self.manifests / (os_name + "-agents.json")).write_text(dump(items), encoding="utf8")

    def fake_command(self, *cmd):
        if cmd[0] == self.root / "bootstrap-host.sh":
            return
        self.assertEqual(cmd[0], "curl")
        self.assertEqual(cmd[cmd.index("--proto") + 1], "=https")
        self.assertTrue(cmd[-1].startswith("https://packages.wazuh.com/"))
        target = cmd[cmd.index("--output") + 1]
        self.assertTrue(target.is_relative_to(self.scratch))
        self.assertEqual(target.parent.name, "agents")
        target.write_bytes(self.packages[target.name])

    def write_cert(self):
        self.cert.parent.mkdir(parents=True)
        self.cert.write_bytes(b"public CA fixture")

    def capture_install(self, args, *, initial_secrets, initial_agents):
        self.assertEqual(args.action, "install")
        self.assertTrue(args.yes)
        self.assertEqual(args.advisor_media, self.model)
        self.assertEqual(obj(args.config), self.site)
        self.assertIsNone(args.secrets_file)
        if initial_agents is not None:
            self.assertIsNone(args.media)
            self.assertEqual(initial_agents, args.config.parent)
            self.assertEqual(
                {p.name: p.read_bytes() for p in (initial_agents / "agents").iterdir()}, self.packages
            )
        else:
            self.assertEqual(args.media, self.offline)
        for p in args.config.parent.rglob("*"):
            if p.is_file():
                for password in initial_secrets.values():
                    self.assertNotIn(password.encode(), p.read_bytes())
        self.write_cert()

    def test_wizard_uses_only_the_ssh_peer_and_reprompts_for_bad_networks(self):
        for bad in ("", "0.0.0.0/0", "127.0.0.1", "224.0.0.1", "::1", "192.0.2.1/24", "192.0.2.0/33"):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                quickstart.access_list(bad)
        self.confirm.side_effect = ["", "", "0.0.0.0/0", "192.0.2.1,192.0.2.1/32,192.0.2.8/29"]
        addresses = {"192.0.2.20": "ens33", "172.17.0.1": "docker0"}
        with (
            patch.object(quickstart, "interfaces", return_value=addresses),
            patch.object(quickstart, "timezone", return_value="UTC"),
            patch.dict(os.environ, SSH_CONNECTION="192.0.2.5 50901 192.0.2.20 22"),
        ):
            site = quickstart.wizard()
        self.assertEqual(site["admin_networks"], ["192.0.2.5/32"])
        self.assertEqual(site["source_networks"], ["192.0.2.1/32", "192.0.2.8/29"])
        self.assertEqual(site["fqdn"], "192.0.2.20")
        self.assertNotIn("docker0", self.output.getvalue())
        self.assertEqual(self.confirm.call_count, 4)

    def assert_untouched(self):
        self.assertFalse(self.home.exists())
        self.install.assert_not_called()
        self.run_host.assert_not_called()
        quickstart.portal_password.assert_not_called()
        quickstart.gen.assert_not_called()

    def test_preview_checks_inputs_without_prompting_or_touching_host(self):
        self.args.preview = True
        quickstart.start(self.args)
        quickstart.check_site.assert_called_once_with(self.site)
        quickstart.check_syslog_ports.assert_called_once_with(self.site, None)
        self.confirm.assert_not_called()
        self.assert_untouched()
        self.assertIn("Предпросмотр", self.output.getvalue())
        self.assertIn("СЕТЕВАЯ", self.output.getvalue())

    def test_corrupted_advisor_rejected_even_at_preview(self):
        self.args.preview = True
        (self.model / advisor.MODEL).write_bytes(b"?" * len(advisor.MODEL))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            quickstart.start(self.args)
        self.confirm.assert_not_called()
        self.assert_untouched()

    def test_cancellation_and_busy_listener_both_precede_password_and_host_setup(self):
        self.confirm.return_value = "нет"
        with self.assertRaisesRegex(ValueError, "отменён"):
            quickstart.start(self.args)
        self.confirm.assert_called_once()
        self.confirm.reset_mock()
        quickstart.check_syslog_ports.side_effect = ValueError("514")
        with self.assertRaisesRegex(ValueError, "514"):
            quickstart.start(self.args)
        self.confirm.assert_not_called()
        self.assert_untouched()

    def test_first_network_start_stages_verified_packages_and_shows_only_public_access(self):
        self.generate_packages()
        self.hidden.side_effect = ["short", self.portal, self.zabbix, self.portal, self.portal]
        quickstart.start(self.args)
        self.assertEqual(self.hidden.call_count, 5)
        self.assertEqual(self.run_host.call_count, 5)
        self.assertEqual(self.run_host.call_args_list[0].args, (self.root / "bootstrap-host.sh", "--yes"))
        self.install.assert_called_once()
        self.assertFalse(self.install.call_args.args[0].config.parent.exists())
        self.assertEqual(
            self.install.call_args.kwargs["initial_secrets"], {"portal": self.portal, "zadmin": self.zabbix}
        )
        text = self.output.getvalue()
        for item in (
            "https://" + self.site["fqdn"] + ":8443/",
            self.site["admin"],
            sha(self.cert),
            "Откройте «Помощник»",
            "./healthcheck.sh",
        ):
            self.assertIn(item, text)
        self.assertNotIn(self.portal, text)
        self.assertNotIn(self.zabbix, text)

    def test_corrupt_download_never_reaches_installer_and_staging_is_removed(self):
        self.generate_packages()
        self.packages["GPG-KEY-WAZUH"] = b"damaged"
        with self.assertRaisesRegex(ValueError, "GPG-KEY-WAZUH"):
            quickstart.start(self.args)
        self.install.assert_not_called()
        self.assertFalse(list(self.scratch.glob("soc-setup-*")))

    def test_offline_resume_reuses_parameters_and_keys_without_a_download(self):
        self.offline_kit()
        self.keys.mkdir(parents=True)
        for name in ("portal", "zadmin"):
            (self.keys / name).touch()
        self.args.config.rename(self.home / "pending.json")
        self.args.config = None
        advisor.healthy.return_value = False
        quickstart.start(self.args)
        self.run_host.assert_called_once_with(
            self.root / "bootstrap-host.sh", "--yes", "--offline", self.offline
        )
        self.install.assert_called_once()
        self.assertEqual(self.install.call_args.kwargs, {"initial_secrets": {}, "initial_agents": None})
        quickstart.check_syslog_ports.assert_called_once_with(self.site, self.site)
        quickstart.portal_password.assert_not_called()
        quickstart.gen.assert_not_called()
        self.assertIn("Помощник пока недоступен", self.output.getvalue())
        self.assertNotIn("Откройте «Помощник»", self.output.getvalue())

    def test_offline_media_does_not_fall_back_to_network_or_trust_damaged_files(self):
        (self.root / quickstart.OFFLINE_MARKER).touch()
        with self.assertRaisesRegex(ValueError, "отсутствует offline"):
            quickstart.start(self.args)
        self.offline_kit().write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "целостность"):
            quickstart.start(self.args)
        (self.offline / "SHA256SUMS").write_bytes(b"replacement")
        with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
            quickstart.start(self.args)
        self.confirm.assert_not_called()
        self.assert_untouched()

    def test_preexisting_installation_never_reprovisions_or_accepts_unrequested_upgrade(self):
        self.args.config = None
        self.install.side_effect = None
        self.write_cert()
        quickstart.state.return_value = {"ready": True, "version": quickstart.VERSION, "config": self.site}
        advisor.enabled.return_value = False
        (self.model / advisor.MODEL).unlink()
        quickstart.start(self.args)
        self.install.assert_called_once()
        parsed = self.install.call_args.args[0]
        self.assertEqual(parsed.action, "install")
        self.assertFalse(parsed.advisor_media or parsed.no_advisor or parsed.config or parsed.media)
        self.assertEqual(self.install.call_args.kwargs, {})
        advisor.healthy.assert_not_called()
        self.assertIn(sha(self.cert), self.output.getvalue())
        self.args.media = self.offline
        with self.assertRaisesRegex(ValueError, "configure.sh"):
            quickstart.start(self.args)
        self.args.media = None
        quickstart.state.return_value["version"] = "0.1.6"
        with self.assertRaisesRegex(ValueError, "update.sh"):
            quickstart.start(self.args)
        self.install.assert_called_once()
        self.run_host.assert_not_called()
        self.confirm.assert_not_called()
        quickstart.portal_password.assert_not_called()


class ReadyKit(KitFixture):
    def setUp(self):
        super().setUp()
        # tests/check.sh mounts the tested packages only. Supply a tiny source release in memory.
        files = {"start.sh": b"launch", "bootstrap-host.sh": b"setup", "ops/quickstart.py": b"source"}
        self.use(patch.object(kit, "discover", return_value=files))
        self.use(patch.object(kit, "pack", side_effect=lambda source: {**source, "SHA256SUMS": b"old"}))
        self.use(
            patch.object(kit, "shutil", SimpleNamespace(disk_usage=lambda _: SimpleNamespace(free=2**30)))
        )

    def test_repeatable_pack_and_verify_kit_modes_and_whitelist(self):
        self.offline_kit()
        (self.model / "unlisted.txt").write_bytes(b"do not export")
        for kind, offline in (("online", None), ("local", self.offline)):
            first = kit.build(self.scratch / (kind + "-a"), self.model, offline)
            second = kit.build(self.scratch / (kind + "-b"), self.model, offline)
            self.assertEqual(sha(first), sha(second))
            self.assertEqual(
                first.with_suffix(".tar.sha256").read_bytes(),
                (sha(first) + "  " + first.name + "\n").encode(),
            )
            with tarfile.open(first) as arc:
                # The transfer volume can be case-insensitive even when the server runs CentOS.
                names = [name.casefold() for name in arc.getnames()]
                self.assertEqual(len(names), len(set(names)))
                files = {m.name.removeprefix(kit.PREFIX + "/"): m for m in arc if m.isfile()}
                self.assertEqual(files["start.sh"].mode, 0o755)
                self.assertEqual(files["bootstrap-host.sh"].mode, 0o755)
                self.assertEqual(files["advisor/" + advisor.MODEL].mode, 0o644)
                self.assertNotIn("advisor/unlisted.txt", files)
                self.assertEqual(
                    {n[8:] for n in files if n.startswith("advisor/")}, set(kit.PINS) | set(kit.NOTICES)
                )
                self.assertEqual(quickstart.OFFLINE_MARKER in files, bool(offline))
                self.assertEqual("offline/host/package.rpm" in files, bool(offline))
                manifest = arc.extractfile(files.pop("SHA256SUMS")).read().decode("ascii")
                self.assertEqual(
                    manifest,
                    "".join(
                        digest(arc.extractfile(files[n]).read()) + "  " + n + "\n" for n in sorted(files)
                    ),
                )

    def test_source_change_during_pack_and_incomplete_output_are_rejected(self):
        item = self.offline_kit()
        files, pins = kit.collect(self.model, self.offline)
        item.write_bytes(b"altered after scanning")
        archive = self.scratch / "bad.tar"
        kit.write_tar(archive, files)
        with self.assertRaisesRegex(ValueError, "целостность"):
            kit.verify_tar(archive, pins)
        del files["offline/host/package.rpm"]
        kit.write_tar(archive, files)
        with self.assertRaisesRegex(ValueError, "Неполная"):
            kit.verify_tar(archive, pins)

    def test_reject_changed_manifest_between_verification_and_read(self):
        self.offline_kit()

        def changed(root, path):
            base = quickstart.offline_media(root, path)
            (base / "SHA256SUMS").write_bytes(b"changed")
            return base

        with (
            patch.object(kit, "offline_media", side_effect=changed),
            self.assertRaisesRegex(ValueError, "Ведомость"),
        ):
            kit.collect(self.model, self.offline)


class LocalExport(KitFixture):
    """Test the explicitly approved export using only tiny generated files."""

    def setUp(self):
        super().setUp()
        self.sums = self.offline / "SHA256SUMS"
        self.reference = self.root / "distribution/offline.SHA256SUMS"
        self.reference.parent.mkdir()
        self.fixed = {f"host/rpms/{n}.rpm": str(n).encode() for n in range(177)}
        self.reference.write_bytes(self.manifest(self.entries(b"official")))
        self.entries_local = self.entries(b"local")
        self.release = {"product": "SOC", "offline": {"files": 182, "sha256sums": sha(self.reference)}}
        self.source = {"manifests/release.json": dump(self.release).encode(), "start.sh": b"launch"}
        self.use(patch.object(kit, "discover", return_value=self.source))
        self.use(patch.object(kit, "pack", side_effect=lambda source: {**source, "SHA256SUMS": b"old"}))

    def entries(self, seed):
        files = {**self.fixed, "images.tar.zst": seed, "host/repodata/repomd.xml": seed}
        for kind in ("primary", "filelists", "other"):
            data = seed + kind.encode()
            files[f"host/repodata/{digest(data)}-{kind}.xml.zst"] = data
        return files

    @staticmethod
    def manifest(files):
        return "".join(f"{digest(data)}  {name}\n" for name, data in sorted(files.items())).encode()

    def write_medium(self):
        for name, data in self.entries_local.items():
            path = self.offline / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.sums.write_bytes(self.manifest(self.entries_local))
        return sha(self.sums)

    def test_authorized_export_changes_only_the_in_memory_release_pin_before_packing(self):
        expected = self.write_medium()
        with patch.object(kit.bundle, "verify", wraps=kit.bundle.verify) as verify:
            files, pins = kit.collect(self.model, self.offline, offline_sha256=expected)
            verify.assert_called_once_with(self.offline)
        updated = json.loads(kit.pack.call_args.args[0]["manifests/release.json"])
        self.assertEqual(updated["offline"]["sha256sums"], expected)
        updated["offline"]["sha256sums"] = sha(self.reference)
        self.assertEqual(updated, self.release)
        self.assertEqual(json.loads(self.source["manifests/release.json"]), self.release)
        self.assertEqual(files["offline/SHA256SUMS"], self.sums.read_bytes())
        self.assertEqual(pins["offline/SHA256SUMS"], expected)
        self.assertEqual(pins["manifests/release.json"], digest(files["manifests/release.json"]))

    def test_reject_wrong_approval_reference_and_payload(self):
        expected = self.write_medium()
        with self.assertRaisesRegex(ValueError, "offline-sha256"):
            kit.collect(self.model, self.offline, "0" * 64)
        extra = self.offline / "unexpected"
        extra.mkdir()
        with self.assertRaisesRegex(ValueError, "Неожиданный путь"):
            kit.collect(self.model, self.offline, expected)
        extra.rmdir()
        (self.offline / "images.tar.zst").write_bytes(b"changed after approval")
        with self.assertRaisesRegex(ValueError, "целостность"):
            kit.collect(self.model, self.offline, expected)
        self.reference.write_bytes(b"altered baseline")
        with self.assertRaisesRegex(ValueError, "эталонная"):
            kit.collect(self.model, self.offline, expected)
        kit.pack.assert_not_called()

    def test_reject_resealed_change_to_any_fixed_file_or_name(self):
        for name in ("host/rpms/0.rpm", "other/0.rpm"):
            entries = dict(self.entries_local)
            del entries["host/rpms/0.rpm"]
            entries[name] = b"not approved"
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "обязательные"):
                self.offline.mkdir(exist_ok=True)
                self.sums.write_bytes(self.manifest(entries))
                kit.collect(self.model, self.offline, sha(self.sums))
        kit.pack.assert_not_called()

    def test_reject_extra_path_duplicate_kind_and_mismatched_metadata_hash(self):
        original = next(name for name in self.entries_local if name.endswith("-other.xml.zst"))
        for name in (
            "host/repodata/extra.xml",
            original.replace("-other.", "-primary."),
            "host/repodata/" + "a" * 64 + "-other.xml.zst",
            "extra.rpm",
        ):
            entries = dict(self.entries_local)
            entries[name] = entries.pop(original)
            with self.subTest(name=name), self.assertRaises(ValueError):
                kit.fixed_files(self.manifest(entries))
        with self.assertRaises(ValueError):
            kit.fixed_files(self.manifest({**self.entries_local, "extra.rpm": b"extra"}))
