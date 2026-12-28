"""Disposable real OpenSearch test. Invoke only on the dedicated QA node from the setup container."""

import json
import secrets
from datetime import timedelta

from soc import indexer
from soc.settings import json_file, site, utc


def check():
    if not {"qa-11", "qa-out", "qa-in", "qa-fw"} <= {x["id"] for x in json_file("assets.json")}:
        raise ValueError("Requires QA assets")
    salt = secrets.token_hex(12)
    name = "soc-events-2001.11.01"
    with indexer.client() as c:
        if c.head("/" + name).status_code != 404:
            raise ValueError("Test name is not free")
        res = indexer.expect(c.put("/" + name, json={"settings": {"number_of_replicas": 0}}))
        if not res.get("acknowledged"):
            raise AssertionError("Index not created")
        # No data from the deployment is written, no separate user or clock change.
        value = {"synthetic": True, "kind": "fixture.retention", "id": salt}
        indexer.expect(c.put("/" + name + "/_doc/" + salt + "?refresh=wait_for", json=value))
        if indexer.expect(c.get("/" + name + "/_doc/" + salt))["_source"] != value:
            raise AssertionError("Fixture")
        today = utc()
        cutoff = today - timedelta(days=site()["retention_days"])
        if indexer.prune_indices(c, cutoff, cutoff, only={name}):
            raise AssertionError("Fresh creation date ignored")
        owned = indexer.expect(c.get("/" + name + "/_count"))["count"] == 1
        if not owned or indexer.expect(c.get("/" + name + "/_doc/" + salt))["_source"] != value:
            raise AssertionError("Not an isolated index")
        after = today + timedelta(days=1)
        removed = indexer.prune_indices(c, after, after, only={name})
        assert removed == 1 and c.head("/" + name).status_code == 404
        return dict(
            utc=today.isoformat(),
            synthetic=True,
            name=name,
            fresh_preserved=True,
            boundary_simulated=after.isoformat(),
            deleted=removed,
            after_status=404,
        )


if __name__ == "__main__":
    print(json.dumps(check()))
