"""Tests for SIMSwap Shield."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from checker import (  # noqa: E402
    DEMO_ACCOUNTS,
    DEMO_PROFILE_NAME,
    DEMO_SCENARIOS,
    MAX_RISK_SCORE,
    PROTECTION_KEYS,
    SIGNALS,
    SIGNAL_KEYS,
    Account,
    assess_all,
    assess_protection,
    assess_risk,
    band_for,
    check_exposure,
    example_assessment,
    exposure_for,
    get_scenario,
    normalise_two_fa,
    protection_rating,
    run_scenario,
    steps_for,
)

HERE = Path(__file__).parent.parent

ALLOWED_DEMO_NAMES = {
    "Demo User (DEMO)",
    "Demo Bank (DEMO)",
    "Demo Email (DEMO)",
    "Demo Social (DEMO)",
    "Demo Money App (DEMO)",
    "Demo Cloud Storage (DEMO)",
}


class TestRiskBands(unittest.TestCase):
    def test_band_boundaries(self):
        self.assertEqual(band_for(0), "LOW")
        self.assertEqual(band_for(1), "MEDIUM")
        self.assertEqual(band_for(39), "MEDIUM")
        self.assertEqual(band_for(40), "HIGH")
        self.assertEqual(band_for(74), "HIGH")
        self.assertEqual(band_for(75), "VERY HIGH")
        self.assertEqual(band_for(120), "VERY HIGH")

    def test_max_score_is_sum_of_weights(self):
        self.assertEqual(MAX_RISK_SCORE, 120)
        self.assertEqual(
            MAX_RISK_SCORE,
            sum(weight for _label, weight, _why in SIGNALS.values()),
        )

    def test_five_signals_defined(self):
        self.assertEqual(
            set(SIGNAL_KEYS),
            {"network_loss", "sms_stopped", "new_sim",
             "recovery_emails", "login_alerts"},
        )


class TestAssessRisk(unittest.TestCase):
    def test_no_signals_is_low_zero(self):
        result = assess_risk({})
        self.assertEqual(result.score, 0)
        self.assertEqual(result.band, "LOW")
        self.assertEqual(result.findings, [])
        self.assertEqual(result.triggered, [])

    def test_missing_keys_count_as_absent(self):
        result = assess_risk()
        self.assertEqual(result.score, 0)
        self.assertEqual(result.band, "LOW")

    def test_single_weak_signal_is_medium(self):
        result = assess_risk({"login_alerts": True})
        self.assertEqual(result.score, 15)
        self.assertEqual(result.band, "MEDIUM")

    def test_sms_stopped_alone_is_medium(self):
        result = assess_risk({"sms_stopped": True})
        self.assertEqual(result.score, 25)
        self.assertEqual(result.band, "MEDIUM")

    def test_network_loss_plus_new_sim_is_high(self):
        result = assess_risk({"network_loss": True, "new_sim": True})
        self.assertEqual(result.score, 60)
        self.assertEqual(result.band, "HIGH")

    def test_all_signals_is_very_high_max(self):
        result = assess_risk({key: True for key in SIGNAL_KEYS})
        self.assertEqual(result.score, 120)
        self.assertEqual(result.band, "VERY HIGH")
        self.assertEqual(len(result.findings), 5)

    def test_each_signal_weight(self):
        expected = {
            "network_loss": 30,
            "sms_stopped": 25,
            "new_sim": 30,
            "recovery_emails": 20,
            "login_alerts": 15,
        }
        for key, weight in expected.items():
            with self.subTest(signal=key):
                result = assess_risk({key: True})
                self.assertEqual(result.score, weight)
                self.assertEqual(result.findings[0].weight, weight)
                self.assertTrue(result.findings[0].reason)

    def test_findings_list_matches_signals_present(self):
        result = assess_risk({"sms_stopped": True,
                              "recovery_emails": True})
        self.assertEqual(result.triggered,
                         ["sms_stopped", "recovery_emails"])

    def test_steps_match_band(self):
        for band in ("LOW", "MEDIUM", "HIGH", "VERY HIGH"):
            with self.subTest(band=band):
                steps = steps_for(band)
                self.assertTrue(steps)
                self.assertIsInstance(steps[0], str)

    def test_steps_differ_by_band(self):
        self.assertNotEqual(steps_for("LOW"), steps_for("VERY HIGH"))
        # The highest band tells the user to call the network now.
        self.assertTrue(any("NOW" in step
                            for step in steps_for("VERY HIGH")))

    def test_unknown_signal_raises(self):
        with self.assertRaises(ValueError):
            assess_risk({"hacked": True})

    def test_unknown_band_raises(self):
        with self.assertRaises(ValueError):
            steps_for("CRITICAL")


class TestProtection(unittest.TestCase):
    def test_none_in_place_is_weak_zero(self):
        result = assess_protection({})
        self.assertEqual(result.done, 0)
        self.assertEqual(result.total, 4)
        self.assertEqual(result.percent, 0)
        self.assertEqual(result.rating, "Weak")
        self.assertEqual(result.missing, list(PROTECTION_KEYS))

    def test_all_in_place_is_well_protected(self):
        result = assess_protection({key: True for key in PROTECTION_KEYS})
        self.assertEqual(result.done, 4)
        self.assertEqual(result.percent, 100)
        self.assertEqual(result.rating, "Well protected")
        self.assertEqual(result.missing, [])

    def test_ratings(self):
        self.assertEqual(protection_rating(4), "Well protected")
        self.assertEqual(protection_rating(3), "Good")
        self.assertEqual(protection_rating(2), "Partial")
        self.assertEqual(protection_rating(1), "Weak")
        self.assertEqual(protection_rating(0), "Weak")

    def test_half_done_is_partial_fifty_percent(self):
        result = assess_protection({"sim_pin": True, "bank_alerts": True})
        self.assertEqual(result.done, 2)
        self.assertEqual(result.percent, 50)
        self.assertEqual(result.rating, "Partial")

    def test_unknown_protection_raises(self):
        with self.assertRaises(ValueError):
            assess_protection({"fingerprint": True})


class TestExposure(unittest.TestCase):
    def test_demo_profile_has_five_accounts(self):
        self.assertEqual(len(DEMO_ACCOUNTS), 5)

    def test_demo_profile_name_is_labelled_demo(self):
        self.assertIn("(DEMO)", DEMO_PROFILE_NAME)

    def test_every_demo_account_is_labelled_demo(self):
        for account in DEMO_ACCOUNTS:
            with self.subTest(name=account.name):
                self.assertIn("(DEMO)", account.name)

    def test_demo_names_are_only_generic_labels(self):
        # The DEMO data may use only generic labels — no real bank,
        # network, organisation or person may be named anywhere.
        names = [DEMO_PROFILE_NAME] + [a.name for a in DEMO_ACCOUNTS]
        self.assertEqual(set(names), ALLOWED_DEMO_NAMES)

    def test_sms_account_is_exposed(self):
        account = Account(name="Demo Bank (DEMO)", kind="bank",
                          two_fa="sms")
        item = exposure_for(account)
        self.assertTrue(item.exposed)
        self.assertEqual(item.verdict, "EXPOSED")

    def test_app_account_is_protected(self):
        account = Account(name="Demo Email (DEMO)", kind="email",
                          two_fa="app")
        item = exposure_for(account)
        self.assertFalse(item.exposed)
        self.assertEqual(item.verdict, "PROTECTED")

    def test_demo_profile_exposure_counts(self):
        result = check_exposure()
        self.assertEqual(result.total, 5)
        self.assertEqual(result.exposed_count, 3)
        self.assertEqual(result.protected_count, 2)
        exposed = [item.account.name for item in result.accounts
                   if item.exposed]
        self.assertEqual(exposed, [
            "Demo Bank (DEMO)",
            "Demo Social (DEMO)",
            "Demo Money App (DEMO)",
        ])

    def test_two_fa_aliases(self):
        self.assertEqual(normalise_two_fa("SMS"), "sms")
        self.assertEqual(normalise_two_fa("text message"), "sms")
        self.assertEqual(normalise_two_fa("Authenticator"), "app")
        self.assertEqual(normalise_two_fa("TOTP"), "app")

    def test_invalid_two_fa_raises(self):
        for bad in ("", "email code", "voice call", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    normalise_two_fa(bad)


class TestDemoScenarios(unittest.TestCase):
    def test_four_scenarios_defined(self):
        self.assertEqual(len(DEMO_SCENARIOS), 4)

    def test_every_scenario_name_is_labelled_demo(self):
        for scenario in DEMO_SCENARIOS:
            with self.subTest(key=scenario.key):
                self.assertIn("(DEMO)", scenario.name)

    def test_all_clear_scenario_is_low(self):
        result = run_scenario("all-clear")
        self.assertEqual(result.risk.band, "LOW")
        self.assertEqual(result.risk.score, 0)
        self.assertEqual(result.protection.done, 4)

    def test_otp_stopped_scenario_is_medium(self):
        result = run_scenario("otp-stopped")
        self.assertEqual(result.risk.band, "MEDIUM")
        self.assertEqual(result.risk.score, 25)

    def test_new_sim_scenario_is_high(self):
        result = run_scenario("new-sim-unasked")
        self.assertEqual(result.risk.band, "HIGH")
        self.assertEqual(result.risk.score, 60)

    def test_swap_in_progress_scenario_is_very_high(self):
        result = run_scenario("swap-in-progress")
        self.assertEqual(result.risk.band, "VERY HIGH")
        self.assertEqual(result.risk.score, 120)
        self.assertEqual(result.protection.done, 0)

    def test_example_is_the_new_sim_scenario(self):
        result = example_assessment()
        self.assertEqual(result.risk.band, "HIGH")
        self.assertEqual(result.risk.score, 60)
        self.assertEqual(result.protection.done, 2)

    def test_unknown_scenario_raises(self):
        with self.assertRaises(ValueError):
            get_scenario("alien-takeover")


class TestAssessAll(unittest.TestCase):
    def test_assess_all_combines_three_parts(self):
        result = assess_all({"network_loss": True, "new_sim": True},
                            {"sim_pin": True})
        self.assertEqual(result.risk.band, "HIGH")
        self.assertEqual(result.protection.done, 1)
        self.assertEqual(result.exposure.exposed_count, 3)

    def test_protection_does_not_lower_risk_score(self):
        # Full protections with every signal present: still VERY HIGH.
        result = assess_all({key: True for key in SIGNAL_KEYS},
                            {key: True for key in PROTECTION_KEYS})
        self.assertEqual(result.risk.score, 120)
        self.assertEqual(result.risk.band, "VERY HIGH")
        self.assertEqual(result.protection.done, 4)


class TestCliSmoke(unittest.TestCase):
    def test_cli_example_runs(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"), "--example"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("HIGH", result.stdout)
        self.assertIn("60/120", result.stdout)
        self.assertIn("Demo Bank (DEMO)", result.stdout)
        self.assertIn("EXPOSED", result.stdout)
        self.assertIn("DEMO data", result.stdout)

    def test_cli_example_json_runs(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"), "--example", "--json"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertTrue(data["demo"])
        self.assertEqual(data["risk"]["band"], "HIGH")
        self.assertEqual(data["risk"]["score"], 60)
        self.assertEqual(data["exposure"]["exposed_count"], 3)
        self.assertTrue(all(a["demo"] for a in
                            data["exposure"]["accounts"]))

    def test_cli_scenario_runs(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"),
             "--scenario", "swap-in-progress"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("VERY HIGH", result.stdout)
        self.assertIn("120/120", result.stdout)

    def test_cli_direct_flags_run(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"),
             "--sms-stopped", "--login-alerts", "--sim-pin"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("HIGH", result.stdout)
        self.assertIn("40/120", result.stdout)

    def test_cli_list_scenarios_runs(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"), "--list-scenarios"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("swap-in-progress", result.stdout)
        self.assertIn("all-clear", result.stdout)

    def test_cli_invalid_scenario_fails(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"),
             "--scenario", "alien-takeover"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
