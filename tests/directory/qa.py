import secrets

from soc.settings import key, site
from tests.portal import Portal, client, login


class DirectoryLogin(Portal):
    def test_local_admin_maps_directory_account_to_site_and_rejects_wrong_secret(self):
        self.assertEqual(site()["auth"], "ldap")
        name = "qa-reader"
        profile = {"login": name, "external": True, "role": "auditor", "sites": ["west"]}
        self.check(self.c.post("/api/admin/users", json=profile))
        with client() as c:
            self.assertEqual(
                c.post("/api/login", json=dict(login=name, password=secrets.token_hex(23))).status_code, 401
            )
            login(c, name, key("directory"))
            user = self.check(c.get("/api/me"))
            self.assertTrue(user["external"])
            self.assertEqual(user["role"], "auditor")
            self.assertEqual(list(user["sites"]), ["west"])
            self.assertEqual(c.get("/api/assets/" + self.primary).status_code, 404)
            self.assertEqual(c.get("/internal/authorize").status_code, 403)
            self.check(self.c.post("/api/admin/users", json=dict(profile, revision=1, enabled=False)))
            self.assertEqual(c.get("/api/me").status_code, 401)
