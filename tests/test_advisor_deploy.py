"""Offline checks for the optional Compose profile. No Docker daemon, media or host writes."""

import contextlib
import hashlib
import io
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from ops import advisor, checks, common, deployment, provision, snapshot
from ops.inputs import template


class AdvisorDeployment(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.use = scope.enter_context
        self.output = self.use(contextlib.redirect_stdout(io.StringIO()))
        root = Path(self.use(tempfile.TemporaryDirectory())).resolve()
        self.home = root / "soc"
        self.base = root / "soc-advisor"
        self.medium = root / "advisor"
        for path in (self.home, self.medium, root / "offline"):
            path.mkdir()
        self.args = SimpleNamespace(
            advisor_media=None,
            no_advisor=False,
            media=root / "offline",
            config=None,
            yes=True,
            preview=False,
            apply=True,
            renew_tls=False,
            backup_dir=root / "backup",
        )
        self.site = template()
        for module in (advisor, deployment, provision):
            self.use(patch.object(module, "HOME", self.home))
        self.use(patch.object(advisor, "BASE", self.base))
        for module in (advisor, provision):
            self.use(patch.object(module, "resources", return_value=(4, 8192)))
        self.use(patch.object(os, "chown", create=True))
        self.use(patch.object(advisor.shutil, "disk_usage", return_value=SimpleNamespace(free=2**30)))
        self.image = self.use(patch.object(advisor, "image_id", return_value=None))
        self.docker = self.use(patch.object(advisor, "run"))
        self.dc = self.use(patch.object(advisor, "dc", return_value=0))
        pins = {}
        for name in (advisor.MODEL, advisor.ARCHIVE):
            payload = name.encode()
            (self.medium / name).write_bytes(payload)
            pins[name] = (len(payload), hashlib.sha256(payload).hexdigest())
        self.use(patch.object(advisor, "PINS", pins))

    def test_compose_no_network_log_or_authority_and_no_core_dependency(self):
        text = (common.ROOT / "compose.yaml").read_text(encoding="utf8")
        left, right = text.split("\n  advisor:\n")
        service, other = right.split("\n  worker:\n")
        for line in (
            'profiles: ["advisor"]',
            "image: " + advisor.TAG,
            "pull_policy: never",
            "restart: unless-stopped",
            "network_mode: none",
            "stop_signal: SIGINT",
            'user: "11010:11010"',
            "read_only: true",
            "privileged: false",
            "cap_drop: [ALL]",
            "no-new-privileges:true",
            "driver: none",
            "mem_limit: 1536m",
            "pids_limit: 48",
            "${SOC_HOME}-advisor/model:/opt/model:ro,Z",
            "${SOC_HOME}-advisor/run:/run/advisor:rw,z",
        ):
            self.assertIn(line, service)
        for key in ("<<:", "ports:", "environment:", "networks:", "depends_on:", "secrets", "docker.sock"):
            self.assertNotIn(key, service)
        self.assertEqual(service.count("${SOC_HOME}"), 2)
        self.assertNotIn("/run/advisor", left + other)
        self.assertNotIn("advisor:", left + other)
        self.assertEqual(len(checks.SERVICES), 11)
        self.assertNotIn("advisor", checks.SERVICES)

    def test_preview_only_discovers_a_new_offline_install_and_respects_opt_out(self):
        self.assertEqual(advisor.plan(self.args, self.site, False), (False, None))
        self.assertEqual(advisor.plan(self.args, self.site, False, fresh=True), (True, self.medium))
        self.args.no_advisor = True
        self.assertEqual(advisor.plan(self.args, self.site, True, fresh=True), (False, None))
        self.assertFalse(self.base.exists())
        self.docker.assert_not_called()
        self.dc.assert_not_called()

    def test_wrong_same_size_model_or_tag_rejected_before_activation(self):
        bad = self.medium / advisor.MODEL
        original = bad.read_bytes()
        bad.write_bytes(b"!" * len(original))
        self.args.advisor_media = self.medium
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            advisor.plan(self.args, self.site, False)
        bad.write_bytes(original)
        self.image.return_value = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "тег"):
            advisor.plan(self.args, self.site, False)
        self.assertFalse(self.base.exists())
        self.docker.assert_not_called()

    def test_recheck_staged_copy_after_confirmation_and_verify_loaded_image(self):
        archive = self.medium / advisor.ARCHIVE
        advisor.verify_kit(self.medium)
        original = archive.read_bytes()
        archive.write_bytes(b"?" * len(original))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            advisor.prepare(self.medium)
        self.docker.assert_not_called()
        archive.write_bytes(original)
        self.image.side_effect = [None, "sha256:" + "0" * 64]
        with self.assertRaisesRegex(ValueError, "Image ID"):
            advisor.prepare(self.medium)
        args = self.docker.call_args.args
        self.assertEqual(args[:5], ("docker", "image", "load", "--quiet", "--input"))
        self.assertEqual(args[5].parent.parent, self.base)
        self.assertFalse(args[5].exists())
        self.assertEqual({p.name for p in self.base.iterdir()}, {"run", "model"})
        self.assertEqual((self.base / "model" / advisor.MODEL).read_bytes(), advisor.MODEL.encode())
        self.assertFalse(self.base.is_relative_to(self.home))

    def test_profile_and_read_only_socket_preserve_existing_networks(self):
        self.site.update(auth="ldap", notifications=[{}])
        self.site["onboarding"]["port_514"] = True
        for enabled in (False, True, False):
            provision.render_compose(self.site, "soc/test:1", enabled, self.home)
            self.assertEqual(advisor.enabled(), enabled)
            override = common.obj(self.home / "networks.json")
            self.assertEqual(set(override["networks"]), {"directory", "notifications"})
            services = override["services"]
            self.assertEqual(services["worker"], {"networks": ["core", "notifications"]})
            self.assertIn("ports", services["receiver"])
            soc = services["soc"]
            self.assertEqual(soc.pop("networks"), ["core", "directory"])
            if enabled:
                self.assertEqual(soc["group_add"], ["11010"])
                self.assertEqual(soc["volumes"], ["${SOC_HOME}-advisor/run:/run/advisor:ro,z"])
                self.assertEqual(soc["environment"], {"SOC_ADVISOR_ENABLED": "1"})
            else:
                self.assertEqual(soc, {})
            with patch.object(advisor, "validate_media") as verify:
                advisor.validate()
                self.assertEqual(verify.call_count, int(enabled))

    def test_core_up_and_health_are_independent_of_a_stopped_advisor(self):
        provision.render_compose(self.site, "soc/test:1", True, self.home)
        self.image.return_value = next(iter(advisor.IMAGE_IDS))
        self.dc.return_value = 1
        with patch.object(deployment, "dc") as core:
            deployment.start_all("--no-recreate")
        core.assert_called_once_with("up", "-d", "--no-recreate", *checks.SERVICES)
        self.assertEqual(self.dc.call_args.args[-1], "advisor")
        self.dc.return_value = ""
        self.assertFalse(advisor.healthy(wait=0))
        self.assertNotIn("/api/ask", str(self.dc.call_args_list))
        self.assertNotIn("stop", str(core.call_args_list))

    def test_live_check_rejects_wrong_container_id_and_probes_only_catalog(self):
        self.dc.return_value = "cid"
        self.docker.return_value = "sha256:" + "0" * 64
        self.assertFalse(advisor.healthy(wait=0))
        digest = next(iter(advisor.IMAGE_IDS))
        self.docker.return_value = digest + " bridge none 11010:11010 true false unless-stopped"
        self.assertFalse(advisor.healthy(wait=0))
        self.dc.side_effect = ["cid", 0]
        self.docker.return_value = digest + " none none 11010:11010 true false unless-stopped"
        self.assertTrue(advisor.healthy(wait=0))
        self.assertEqual(self.dc.call_args.args[:5], ("exec", "-T", "soc", "python", "-c"))
        self.assertIn("fetch_catalog", self.dc.call_args.args[-1])
        self.assertTrue(self.dc.call_args.kwargs["quiet"])

    def test_do_not_start_a_retagged_image_or_accept_a_leftover_container(self):
        self.image.return_value = "sha256:" + "0" * 64
        advisor.reconcile(True)
        self.dc.assert_not_called()
        self.dc.side_effect = [0, "stale"]
        with self.assertRaisesRegex(ValueError, "контейнер остался"):
            advisor.reconcile(False)

    def configure_node(self, active):
        provision.render_compose(self.site, "soc/test:1", active, self.home)
        prior = {
            "ready": True,
            "image": "soc/test:1",
            "config": self.site,
            "files": {"secrets/registrar": "v"},
            "deployment": "d",
            "version": "0.1.6",
        }
        if active:
            prior["advisor"] = True
        for name in (
            "preflight",
            "host_checks",
            "imports",
            "check_site",
            "check_syslog_ports",
            "wizard",
            "validate",
            "recreate",
            "complete",
            "firewall",
            "health",
            "setup",
            "agent_media",
            "xp_group",
            "certificates",
            "audit",
            "dc",
        ):
            self.use(patch.object(deployment, name))
        for name, value in (
            ("state", prior),
            ("obj", self.site),
            ("fingerprints", prior["files"]),
            ("prepare_updates", {}),
            ("release_image", prior["image"]),
            ("image_for", prior["image"]),
            ("code_id", "d"),
        ):
            self.use(patch.object(deployment, name, return_value=value))
        self.use(patch.object(advisor, "validate_media"))
        self.use(patch.object(advisor, "prepare"))
        self.image.return_value = next(iter(advisor.IMAGE_IDS))
        self.use(patch.object(provision, "CFG", self.home))
        self.use(patch.object(provision, "KEYS", self.home))

    def test_enabling_and_disabling_recreates_only_portal(self):
        self.configure_node(False)
        self.args.apply = False
        self.args.advisor_media = self.medium
        deployment.configure(self.args)
        self.assertTrue(advisor.enabled())
        deployment.state.return_value["advisor"] = True
        self.args.advisor_media = None
        self.args.no_advisor = True
        deployment.configure(self.args)
        self.assertFalse(advisor.enabled())
        self.assertEqual(deployment.recreate.call_args_list, [call(["soc"]), call(["soc"])])
        self.dc.assert_any_call("--profile", "advisor", "rm", "--stop", "--force", "advisor")
        self.dc.assert_called_with("--profile", "advisor", "ps", "--all", "--quiet", "advisor", capture=True)
        deployment.wizard.assert_not_called()
        deployment.firewall.assert_not_called()
        deployment.certificates.assert_not_called()
        deployment.setup.assert_not_called()
        self.assertFalse((self.home / "site.json").exists())
        self.assertEqual(self.site, template())

    def test_upgrade_backs_up_old_mode_first_and_a_later_update_keeps_choice(self):
        self.configure_node(False)
        modes = []
        self.args.advisor_media = self.medium
        with patch.object(snapshot, "backup", side_effect=lambda *a, **kw: modes.append(advisor.enabled())):
            deployment.configure(self.args, upgrade=True)
            self.assertTrue(advisor.enabled())
            deployment.state.return_value["advisor"] = True
            self.args.advisor_media = None
            deployment.configure(self.args, upgrade=True)
            self.assertTrue(advisor.enabled())
        self.assertEqual(modes, [False, True])
        self.assertEqual(self.site, template())
        self.assertNotIn(str(self.medium), str(deployment.audit.call_args_list))

    def make_snapshot(self):
        """Exercise real tar and directory swaps. Simulate the dedicated root's OS and services."""
        self.configure_node(True)
        data = self.home.parent / "storage"
        self.site["data"] = str(data)
        prior = deployment.state.return_value
        prior["version"] = common.VERSION
        cfg = self.home / "config"
        for path in (cfg, data / "pg", data / "status", self.args.backup_dir, self.base):
            path.mkdir(parents=True)
        (self.base / advisor.MODEL).write_bytes(b"synthetic large model")
        (data / "pg/PG_VERSION").write_bytes(b"16")
        (cfg / "site.json").write_text(common.dump(self.site), encoding="utf8")
        (self.home / "installed.json").write_text(common.dump(prior), encoding="utf8")
        self.use(patch.object(snapshot, "HOME", self.home))
        self.use(patch.object(snapshot, "CFG", cfg))
        self.use(patch.object(os, "fsync"))
        for name, value in (
            ("state", prior),
            ("fingerprints", prior["files"]),
            ("directory_ok", True),
            ("private", None),
            ("dc", ""),
            ("run", "100 storage"),
            ("host_checks", None),
            ("readiness", None),
            ("health", None),
            ("firewall", None),
            ("validate", None),
            ("check_site", None),
            ("audit", None),
            ("code_id", prior["deployment"]),
            ("image_for", prior["image"]),
        ):
            self.use(patch.object(snapshot, name, return_value=value))
        archive = snapshot.backup(self.args.backup_dir, prior, auto=True)
        with tarfile.open(archive, "r:gz") as arc:
            self.assertFalse(any(advisor.MODEL in name or "advisor.sock" in name for name in arc.getnames()))
        self.args.archive = archive
        self.args.sha256 = common.sha(archive)
        original = Path.stat

        def root_stat(path, *args, **kw):
            result = original(path, *args, **kw)
            if path == archive:
                return SimpleNamespace(st_mode=0o100600, st_uid=0)
            return result

        self.use(patch.object(Path, "stat", root_stat))
        snapshot.dc.reset_mock()

    def test_restore_without_model_stops_the_optional_profile_and_preserves_media(self):
        self.make_snapshot()
        self.args.no_advisor = True
        snapshot.restore(self.args)
        snapshot.dc.assert_any_call("--profile", "advisor", "down", "-t", "90")
        self.assertFalse(advisor.enabled())
        self.assertFalse(common.obj(self.home / "installed.json")["advisor"])
        self.assertTrue((self.base / advisor.MODEL).is_file())
        advisor.validate_media.assert_not_called()
        self.dc.assert_not_called()

    def test_interrupted_restore_stops_new_profile_before_restarting_previous_mode(self):
        self.make_snapshot()
        self.args.no_advisor = True
        snapshot.health.side_effect = [RuntimeError("synthetic"), None]
        with self.assertRaisesRegex(RuntimeError, "synthetic"):
            snapshot.restore(self.args)
        snapshot.dc.assert_any_call("--profile", "advisor", "down", "-t", "75", required=False)
        self.assertTrue(advisor.enabled())
        self.assertTrue(common.obj(self.home / "installed.json")["advisor"])
        self.dc.assert_called_once_with(
            "up", "-d", "--no-deps", "--pull", "never", "advisor", required=False, quiet=True
        )

    def test_conflicting_options_rejected_for_all_deployment_actions(self):
        with patch.dict(sys.modules, {"fcntl": Mock()} if os.name == "nt" else {}):
            from ops.cli import parser

        for command in ("install", "configure", "update", "restore"):
            args = [command, "--advisor-media", "advisor"]
            if command == "restore":
                args += ["--sha256", "a" * 64, "soc.tar.gz"]
            self.assertEqual(parser().parse_args(args).advisor_media, Path("advisor"))
            with (
                self.subTest(command=command),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                parser().parse_args([*args, "--no-advisor"])
