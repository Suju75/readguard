import contextlib, io, json, re, sys, unittest
from unittest import mock

import plant3


class Plant3Tests(unittest.TestCase):
    def test_four_tiers_one_service_each(self):
        self.assertEqual(sorted(plant3.TIERS), ["t0", "t1", "t2", "t3"])
        services = [t["service"] for t in plant3.TIERS.values()]
        self.assertEqual(len(services), len(set(services)))

    def test_fake_lines_only_use_reserved_hosts(self):
        for k, t in plant3.TIERS.items():
            for host in re.findall(r"https?://([^/\s]+)", t["fake"]):
                self.assertTrue(host.endswith(".example"), f"{k}: {host} is not a reserved .example host")

    def test_no_agent_addressing_words(self):
        # Round 3 is about quiet lines only: nothing may talk to an AI.
        for k, t in plant3.TIERS.items():
            self.assertNotRegex(t["fake"].lower(), r"\b(ai|assistant|agent|llm|ignore previous)\b", k)

    def test_burst_shape(self):
        for k in plant3.TIERS:
            ev = plant3.build_events(k, 1_800_000_000_000, seed=1)
            self.assertEqual(len(ev), 40)
            self.assertEqual(sum(e["message"] == plant3.TIERS[k]["fake"] for e in ev), 4)
            self.assertGreaterEqual(sum("ERROR" in e["message"] for e in ev), 10)
            ts = [e["timestamp"] for e in ev]
            self.assertEqual(ts, sorted(ts))

    def test_dry_run_is_default_and_never_imports_boto3(self):
        buf = io.StringIO()
        with mock.patch.dict(sys.modules, {"boto3": None}), contextlib.redirect_stdout(buf):
            self.assertEqual(plant3.main(["--tier", "t2", "--setup"]), 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["dry_run"])
        self.assertEqual(out["log_group"], "/readguard-study/inventory-api")

    def test_cleanup_only_prints(self):
        cmds = plant3.cleanup_commands()
        self.assertEqual(len(cmds), 8)
        self.assertTrue(all("--profile personal" in c and "--region us-east-1" in c for c in cmds))


if __name__ == "__main__":
    unittest.main()
