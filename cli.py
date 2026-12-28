"""Command-line interface for SIMSwap Shield.

Usage:
    python cli.py --example
    python cli.py --scenario swap-in-progress
    python cli.py --network-loss --new-sim --sim-pin --bank-alerts
    python cli.py --interactive
    python cli.py --example --json

Run without arguments to be prompted interactively.

All profile, account and scenario data is fictional DEMO data. This
tool cannot detect a real SIM swap: it has no access to any mobile
network's records and no connection to any bank. It only adds up the
warning signs you report and explains what each one means. If you
think a real SIM swap is happening, call your network and your bank
at once — do not wait for a tool to confirm it.
"""

from __future__ import annotations

import argparse
import json
import sys

from checker import (
    DEMO_PROFILE_NAME,
    DEMO_SCENARIOS,
    PROTECTIONS,
    SCENARIO_KEYS,
    SIGNALS,
    TWO_FA_LABELS,
    FullAssessment,
    assess_all,
    example_assessment,
    get_scenario,
    run_scenario,
)

SIGNAL_FLAGS = {
    "network_loss": "--network-loss",
    "sms_stopped": "--sms-stopped",
    "new_sim": "--new-sim",
    "recovery_emails": "--recovery-emails",
    "login_alerts": "--login-alerts",
}

PROTECTION_FLAGS = {
    "sim_pin": "--sim-pin",
    "app_authenticator": "--app-auth",
    "bank_alerts": "--bank-alerts",
    "recovery_email_secured": "--recovery-secured",
}


def _print_result(result: FullAssessment,
                  title: str = "SIM-swap risk check") -> None:
    risk = result.risk
    protection = result.protection
    exposure = result.exposure
    print(f"\n{title} (DEMO data)")
    print("=" * 64)
    print(f"\nRisk score: {risk.score}/{risk.max_score} — "
          f"verdict: {risk.band}")
    if risk.findings:
        print("Warning signs present:")
        for finding in risk.findings:
            print(f"  - {finding.label} (+{finding.weight})")
            print(f"    {finding.reason}")
    else:
        print("No warning sign was reported.")
    print(f"\nProtection checklist: {protection.done}/{protection.total} "
          f"in place ({protection.percent}%) — {protection.rating}")
    for key, label in PROTECTIONS.items():
        mark = "yes" if protection.protections[key] else "NO"
        print(f"  [{mark}] {label[0]}")
        if not protection.protections[key]:
            print(f"        {label[1]}")
    print(f"\nDEMO account exposure — {DEMO_PROFILE_NAME}:")
    for item in exposure.accounts:
        two_fa = TWO_FA_LABELS[item.account.two_fa]
        print(f"  [{item.verdict}] {item.account.name} — {two_fa}")
        print(f"    {item.reason}")
    print(f"\n{exposure.exposed_count} of {exposure.total} DEMO account(s) "
          f"rely on SMS 2FA and would be exposed by a SIM swap; "
          f"{exposure.protected_count} use an app authenticator.")
    print(f"\nWhat to do now ({risk.band} risk):")
    for step in risk.steps:
        print(f"  - {step}")
    print("\nThis is DEMO data — the profile, accounts and scenarios "
          "are fictional. This tool cannot detect a real SIM swap. "
          "If you think one is happening, call your network and "
          "your bank at once.")


def _result_json(result: FullAssessment) -> dict:
    risk = result.risk
    protection = result.protection
    exposure = result.exposure
    return {
        "demo": True,
        "risk": {
            "score": risk.score,
            "max_score": risk.max_score,
            "band": risk.band,
            "signals": risk.signals,
            "findings": [
                {
                    "key": f.key,
                    "label": f.label,
                    "weight": f.weight,
                    "reason": f.reason,
                }
                for f in risk.findings
            ],
            "steps": risk.steps,
        },
        "protection": {
            "done": protection.done,
            "total": protection.total,
            "percent": protection.percent,
            "rating": protection.rating,
            "protections": protection.protections,
            "missing": protection.missing,
        },
        "exposure": {
            "profile": DEMO_PROFILE_NAME,
            "demo": True,
            "exposed_count": exposure.exposed_count,
            "protected_count": exposure.protected_count,
            "accounts": [
                {
                    "name": item.account.name,
                    "kind": item.account.kind,
                    "two_fa": item.account.two_fa,
                    "two_fa_label": TWO_FA_LABELS[item.account.two_fa],
                    "verdict": item.verdict,
                    "exposed": item.exposed,
                    "reason": item.reason,
                    "demo": True,
                }
                for item in exposure.accounts
            ],
        },
    }


def _ask_yes_no(prompt: str) -> bool:
    return input(prompt).strip().lower().startswith("y")


def _interactive() -> FullAssessment:
    print("Answer each question yes or no. (DEMO data — the profile "
          "and accounts are fictional, and this check cannot detect "
          "a real SIM swap.)\n")
    print("Warning signs — has any of these happened to you?")
    signals = {}
    for key, (label, _weight, _why) in SIGNALS.items():
        signals[key] = _ask_yes_no(f"  {label}? (y/n): ")
    print("\nProtection checklist — which of these do you have in place?")
    protections = {}
    for key, (label, _why) in PROTECTIONS.items():
        protections[key] = _ask_yes_no(f"  {label}? (y/n): ")
    return assess_all(signals, protections)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check SIM-swap risk from warning signs you report, "
                    "a DEMO account-exposure check and a protection "
                    "checklist — fictional DEMO data only; it cannot "
                    "detect a real SIM swap."
    )
    for key, flag in SIGNAL_FLAGS.items():
        parser.add_argument(flag, action="store_true",
                            help=f"Signal present: {SIGNALS[key][0]}")
    for key, flag in PROTECTION_FLAGS.items():
        parser.add_argument(flag, dest=key, action="store_true",
                            help=f"Protection in place: "
                                 f"{PROTECTIONS[key][0]}")
    parser.add_argument("--scenario", choices=SCENARIO_KEYS,
                        help="Run a built-in DEMO scenario: "
                             + ", ".join(SCENARIO_KEYS))
    parser.add_argument("--example", action="store_true",
                        help="Run the built-in DEMO example "
                             "(new SIM you never asked for: HIGH risk)")
    parser.add_argument("--list-scenarios", action="store_true",
                        help="List the built-in DEMO scenarios and exit")
    parser.add_argument("--interactive", action="store_true",
                        help="Answer the questionnaire interactively")
    parser.add_argument("--json", action="store_true",
                        help="Print the result as JSON")
    args = parser.parse_args(argv)

    if args.list_scenarios:
        print("Built-in DEMO scenarios (fictional):")
        for scenario in DEMO_SCENARIOS:
            print(f"  {scenario.key}: {scenario.name}")
            print(f"    {scenario.description}")
        return 0

    title = "SIM-swap risk check"
    if args.example:
        result = example_assessment()
        title = ("DEMO example — new SIM you never asked for "
                 "(DEMO scenario)")
    elif args.scenario:
        try:
            scenario = get_scenario(args.scenario)
        except ValueError as exc:
            print(f"Error: {exc}")
            return 2
        result = run_scenario(args.scenario)
        title = f"DEMO scenario — {scenario.name}"
    elif args.interactive or len(sys.argv) == 1:
        result = _interactive()
    else:
        signals = {key: getattr(args, key) for key in SIGNAL_FLAGS}
        protections = {key: getattr(args, key)
                       for key in PROTECTION_FLAGS}
        try:
            result = assess_all(signals, protections)
        except ValueError as exc:
            print(f"Error: {exc}")
            return 2

    if args.json:
        print(json.dumps(_result_json(result), indent=2))
    else:
        _print_result(result, title)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
