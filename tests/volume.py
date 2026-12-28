"""Non-network load sample for checking growth of an ACL window. All records are synthetic."""

import time

from tests.portal import Portal


class AclWindow(Portal):
    def test_storm(self):
        line = '%ASA-4-106023: Deny tcp src inside:192.0.2.182/8222 dst outside:192.0.2.155/443 by access-group "QA"'
        times = []
        for i in range(4):
            start = time.perf_counter()
            results = self.send(
                "cisco",
                [
                    dict(ts=self.time(1), uid="burst" + str(j), message=line)
                    for j in range(200 * i, 200 * i + 200)
                ],
            )
            times.append(round(time.perf_counter() - start, 3))
            self.assertTrue(all(x["status"] == "accepted" for x in results))
        print("Elapsed per 200 ACL records", times, flush=True)
        (case,) = self.cases("asa-deny")
        self.assertEqual(len(self.detail(case)["evidence"]), 800)
        self.assertLess(times[-1], max(2.5 * times[0], 2.0))
