"""Lab verifier must never follow an SSO redirect to another destination."""

import unittest

from fieldkit.check_client import check_scope, safe_target


class Client(unittest.TestCase):
    def test_only_explicit_local_paths(self):
        self.assertEqual(safe_target("/api/me"), "https://10.77.40.49/api/me")
        for path in (
            "//example.invalid",
            "http://example.invalid/",
            "/xx\\other",
            "/a\nb",
            "",
        ):
            with self.assertRaises(ValueError):
                safe_target(path)

    def test_must_run_in_internal_veth_only(self):
        links = [
            {"ifname": "lo"},
            {
                "ifname": "qa0",
                "addr_info": [{"local": "10.77.40.1"}, {"local": "10.77.40.2"}],
            },
        ]
        check_scope(links, [])
        for addresses, routes in (
            (links, [{"dst": "default"}]),
            (links + [{"ifname": "ens160"}], []),
            (links[:1], []),
        ):
            with self.assertRaises(ValueError):
                check_scope(addresses, routes)
