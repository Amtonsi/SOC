import ast
import unittest

from capacity import PROFILES, capacity
from pins import BASE
from policy import answer


def data(**changes):
    fields = dict(
        kind="capacity",
        origin="demo",
        profile="minimal",
        raw=14,
        days=30,
        eps=5,
        queue_mib=128,
        queue_records=50000,
        cpu=4,
        ram_mib=6144,
        free_gib=40,
        observed=5,
    )
    return {**fields, **changes}


class Capacity(unittest.TestCase):
    def test_baselines_match_stock_installer(self):
        tree = ast.parse((BASE.parent.parent / "ops/inputs.py").read_bytes())
        value = next(
            x.value
            for x in tree.body
            if isinstance(x, ast.Assign) and any(getattr(t, "id", None) == "PROFILES" for t in x.targets)
        )
        specs = ast.literal_eval(value)
        self.assertEqual({k: row[:3] for k, row in specs.items()}, PROFILES)

    def test_new_host_disk_reserve(self):
        output = capacity(data())
        self.assertEqual([d["new"] for d in output["diffs"]], ["75"])
        self.assertIn("55,21", " ".join(output["facts"]))
        self.assertIn("10000", " ".join(output["facts"]))
        self.assertTrue(any("35 %" in s for s in output["issues"]))

    def test_above_estimate_below_reserve(self):
        output = capacity(data(free_gib=60))
        self.assertEqual(output["diffs"][0]["new"], "75")
        self.assertIn("15 ГиБ", str(output["issues"]))

    def test_first_install_minimum_and_cpu_ram(self):
        out = capacity(
            data(eps=1, observed=1, profile="standard", cpu=4, ram_mib=4096, raw=1, days=1, free_gib=50)
        )
        self.assertEqual([d["new"] for d in out["diffs"]], ["6", "11500", "100"])
        self.assertNotIn("/retention_days", str(out["diffs"]))

    def test_does_not_lower_load_or_storage(self):
        out = capacity(data(profile="expanded", cpu=12, ram_mib=24576, eps=75, observed=10, free_gib=5000))
        self.assertFalse(out["diffs"])
        self.assertFalse(out["issues"])
        self.assertIn("75", str(out["facts"]))

    def test_measured_average_above_expected(self):
        out = capacity(data(profile="minimal", observed=20, free_gib=1024))
        self.assertEqual([d["field"] for d in out["diffs"]], ["/expected_eps"])
        self.assertEqual(out["diffs"][0]["new"], "20")
        self.assertIn("2500", str(out["facts"]))

    def test_model_does_not_see_profile_or_resource_fields(self):
        seen = []

        def classify(q, previous):
            seen.append((q, previous))
            return "suggest"

        res = answer({"case": data(), "question": "Предложи правку", "previous": "check"}, classify)
        self.assertEqual(seen, [("Предложи правку", "check")])
        self.assertEqual(res["diffs"][0]["new"], "75")
        self.assertIn("ops/inputs.py", res["reference"])

    def test_no_reduction_on_unrequested_change(self):
        ask = {"case": data(), "question": "Хватает ли места на диске?", "previous": "none"}
        result = answer(ask, lambda *_: "suggest")
        self.assertEqual(result["intent"], "check")
        self.assertFalse(result["diffs"])
        self.assertIn("35 ГиБ", str(result))

    def test_invalid_retention_or_limits(self):
        for changes in [
            dict(raw=31),
            dict(raw=0),
            dict(days=3651),
            dict(eps=0),
            dict(cpu=False),
            dict(ram_mib=-1),
            dict(queue_mib=9),
            dict(queue_records=99),
            dict(free_gib=-1),
            dict(observed=100001),
            dict(profile="other"),
            dict(root="private"),
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                capacity(data(**changes))


if __name__ == "__main__":
    unittest.main()
