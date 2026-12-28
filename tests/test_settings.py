"""Field boundaries exercised against the public host configuration validator."""

import unittest

from ops.inputs import check_site, template


class Settings(unittest.TestCase):
    def test_label_types_and_reserved_sources_rejected(self):
        c = template()
        check_site(c, host=False)
        for obj in (
            dict(label=["not-text"]),
            dict(label="   "),
            dict(label="line\nnext"),
            dict(password_days=True),
        ):
            x = dict(c, sites={"main": dict(c["sites"]["main"], **obj)})
            with self.subTest(value=obj), self.assertRaises(ValueError):
                check_site(x, host=False)
        for sources in [["soc"], ["agent"], ["missing"], [], ["usb", "usb"], "usb"]:
            with self.subTest(value=sources), self.assertRaises(ValueError):
                check_site(dict(c, sources=sources), host=False)

    def test_routes_require_distinct_network_and_transport_and_boolean_mark(self):
        def validate(*routes):
            return check_site(dict(template(), syslog_routes=list(routes)), host=False)

        route = dict(asset="relay", transport="tls", network="192.0.2.6/32", source="cisco", synthetic=True)
        validate(route, dict(route, transport="tcp"))
        for invalid in (
            dict(synthetic="false"),
            dict(network="192.0.3.2/32"),
            dict(transport="udp", relay="192.0.2.11"),
            dict(encoding="ASCII"),
            dict(asset="wrong name"),
        ):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                validate(dict(route, **invalid))
        with self.assertRaises(ValueError):
            validate(route, dict(route, network="192.0.2.0/28"))

    def test_delivered_adapters_and_host_manifest_agree(self):
        from ops.inputs import published_sources
        from soc.adapters import REGISTRY

        self.assertEqual(published_sources(), set(REGISTRY) - {"soc", "agent"})
        self.assertEqual(published_sources(), set(template()["sources"]))

    def test_secret_preview_rejects_unknown_keys_and_reuse_without_printing_values(self):
        import secrets

        from ops.provision import validate_secrets

        first = "Fz8!" + secrets.token_hex(20)
        validate_secrets({"portal": first})
        for obj in (
            {"typo": first},
            {"portal": first, "zadmin": first},
            {"portal": first + " "},
            {"indexer": first + ":"},
            {"zadmin": first[:5]},
        ):
            with self.assertRaises(ValueError) as err:
                validate_secrets(obj)
            self.assertNotIn(first, str(err.exception))

    def test_optional_directory_bind_dn_is_fixed_and_only_login_varies(self):
        def config(**kw):
            ldap = dict(host="directory.test", port=1636, domain="soc.test", **kw)
            return check_site(dict(template(), auth="ldap", ldap=ldap), host=False)

        config()
        config(user_dn="uid={login},ou=people,dc=soc,dc=test")
        for dn in [
            "uid={login},ou={login}",
            "uid=other,dc=test",
            "uid={login},dc=bad\nvalue",
            "uid={login},dc={other}",
        ]:
            with self.subTest(value=dn), self.assertRaises(ValueError):
                config(user_dn=dn)

    def test_watchlist_refuses_typos_and_unusable_filters(self):
        from soc.rules import validate
        from soc.settings import json_file

        base = json_file("rules.json")
        validate(base)
        for x in (
            dict(priority=True),
            dict(threshold=1.2),
            dict(exclude=[17]),
            dict(title="  "),
            dict(enabeld=True),
        ):
            doc = dict(base, rules=[dict(base["rules"][0], **x), *base["rules"][1:]])
            with self.subTest(invalid=x), self.assertRaises(ValueError):
                validate(doc)
        for key, vals in [
            ("trusted_usb", [True]),
            ("matrix", [{"site": "main", "from": "IT", "to": "OT", "protocol": "tcp", "ports": [70000]}]),
        ]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                validate(dict(base, **{key: vals}))

    def test_notice_settings_refresh_all_outbox_writers_and_reject_duplicates(self):
        from ops.checks import components

        c = template()
        dest = dict(type="webhook", url="https://soc-desk.example.test/events", priority=2)
        d = dict(c, notifications=[dest])
        check_site(d, host=False)
        self.assertEqual(set(components(c, d, ["config/site.json"])), {"soc", "worker", "receiver"})
        for invalid in [
            [dest, dest],
            [{}],
            [dict(dest, url="https://host:70000/post")],
            [dict(dest, url="https://u:s@host.test/post")],
        ]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check_site(dict(c, notifications=invalid), host=False)
