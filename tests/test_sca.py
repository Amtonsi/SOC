"""SCA recommendations describe a benchmark. Only actual activity should feed behavior rules."""

import json

from soc.wazuh import classify
from tests.portal import Portal


class Assessment(Portal):
    def deliver(self, location, payload, offset=0):
        row = {
            "location": location,
            "agent": {"id": "000"},
            "full_log": json.dumps(payload) if isinstance(payload, dict) else payload,
        }
        source, message = classify(row)
        eid = self.put(source, offset, **message)
        return self.check(self.c.get("/api/events/" + eid))

    def test_sca_remediation_is_not_a_linux_policy_change(self):
        sample = {
            "type": "check",
            "policy_id": "local",
            "check": {
                "id": 12,
                "result": "failed",
                "title": "Check approval",
                "remediation": "If changed, check /etc/sudoers and /etc/audit/audit.rules.",
            },
        }
        e = self.deliver("sca", sample)
        self.assertEqual((e["source"], e["kind"]), ("integrity", "sca.check"))
        self.assertEqual(e["data"]["result"], "failed")
        self.assertEqual(e["data"]["check_id"], "12")
        self.assertNotIn("remediation", e["data"])
        self.assertFalse(self.cases("admin-change"))
        real = self.deliver("journald", "audit: modified file /etc/sudoers", 1)
        self.assertEqual(real["kind"], "admin.policy")
        self.assertEqual(len(self.cases("admin-change")), 1)

    def test_sca_summary_and_internal_messages_do_not_invent_os_activity(self):
        recap = self.deliver("sca", {"type": "summary", "policy_id": "local", "score": 52.083332061767578})
        self.assertEqual(recap["kind"], "sca.summary")
        self.assertEqual(recap["data"]["score"], 52.083332061767578)
        visible = self.dashboard(section="integrity")
        self.assertTrue(any(x["subject"] == "finding:sca:local" for x in visible["states"]))
        for i, loc in enumerate(("rootcheck", "wazuh-monitord"), 1):
            msg = self.deliver(loc, "description: updated /etc/sudoers", i)
            self.assertEqual(msg["kind"], "other.message")
        self.assertFalse(self.cases("admin-change"))
