"""SIMSwap Shield — core SIM-swap risk check (DEMO data).

What this tool does:
  1. Scores SIM-swap risk from user-supplied signals — things like
     a sudden unexplained loss of network, SMS/OTP messages suddenly
     stopping, a new SIM issued that you did not ask for, account
     recovery emails you did not request, and unusual login alerts.
     Each signal carries a weight, and the total score maps to a
     verdict: LOW, MEDIUM, HIGH or VERY HIGH.
  2. Checks a fictional DEMO profile's accounts for exposure: which
     accounts rely on SMS-based 2FA (the codes go to the SIM, so a
     swapped SIM receives them) and which use an app-based
     authenticator (the codes stay on your phone, not the SIM).
  3. Scores a protection checklist — SIM lock/PIN set, app
     authenticator enabled, bank alerts on, recovery email secured.
  4. Gives a plain-language "what to do now" list for the verdict.

What it does NOT do: it cannot detect a real SIM swap. There is no
access to any mobile network's records, no live check of whether a
SIM has been swapped, and no connection to any bank. It only adds up
the warning signs you report, plus a fictional DEMO profile, and
explains what each finding means. Every person, bank and network
named here is fictional and labelled DEMO. If you think a real SIM
swap is happening, call your network and your bank at once — do not
wait for a tool to confirm it.

Scoring (explained in full in ``assess_risk``):
  Each signal has a weight (see SIGNALS below). The risk score is
  the sum of the weights of the signals present, out of 120.
    0          -> LOW
    1 - 39     -> MEDIUM
    40 - 74    -> HIGH
    75 - 120   -> VERY HIGH
  The protection score is separate: the number of the four
  protections in place, out of 4. It does not lower the risk score —
  a swap can be under way even with good protections — but it is
  reported alongside the verdict, because the protections decide how
  much damage a swap can do.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Risk signals
# ---------------------------------------------------------------------------
# key -> (plain-language label, weight out of 120, why it matters)
# Weights reflect how strongly each sign points at a SIM swap rather
# than at an ordinary outage or a forgotten password: a SIM you never
# asked for and a phone that suddenly has no service are the
# strongest signs, because both are exactly what a swap looks like
# from the victim's side.

SIGNALS: dict[str, tuple[str, int, str]] = {
    "network_loss": (
        "Recent unexplained loss of network",
        30,
        "Your phone suddenly shows 'No Service' or 'Emergency calls "
        "only' for no clear reason. After a swap, your old SIM stops "
        "working because the number now lives on the criminal's SIM.",
    ),
    "sms_stopped": (
        "SMS / OTP messages suddenly stopped",
        25,
        "One-time codes and texts stop arriving even though data or "
        "Wi-Fi still works. After a swap, SMS goes to the new SIM, "
        "so the codes arrive on the criminal's phone instead of yours.",
    ),
    "new_sim": (
        "New SIM issued recently that you did not request",
        30,
        "Your network tells you a replacement SIM was issued, or a "
        "new SIM was activated on your number, and you did not ask "
        "for one. This is the swap itself: the number has been moved.",
    ),
    "recovery_emails": (
        "Account recovery emails you did not request",
        20,
        "Password-reset or account-recovery emails arrive that you "
        "did not ask for. With your number, a criminal can request a "
        "reset, receive the SMS code, and take over the account.",
    ),
    "login_alerts": (
        "Unusual login alerts",
        15,
        "Alerts about logins from places or devices you do not "
        "recognise. A login alert on its own can be a false alarm, "
        "but together with the other signals it points at a takeover "
        "already under way.",
    ),
}

SIGNAL_KEYS = tuple(SIGNALS)

MAX_RISK_SCORE = sum(weight for _label, weight, _why in SIGNALS.values())

# Verdict bands: (lowest score in the band, verdict).
RISK_BANDS = (
    (75, "VERY HIGH"),
    (40, "HIGH"),
    (1, "MEDIUM"),
    (0, "LOW"),
)


def band_for(score: int) -> str:
    """Return the verdict band (LOW / MEDIUM / HIGH / VERY HIGH)."""
    for lowest, band in RISK_BANDS:
        if score >= lowest:
            return band
    return "LOW"  # unreachable — 0 is the lowest band


# ---------------------------------------------------------------------------
# Protection checklist
# ---------------------------------------------------------------------------
# key -> (plain-language label, why it helps)
# Each protection is worth 1 point out of 4.

PROTECTIONS: dict[str, tuple[str, str]] = {
    "sim_pin": (
        "SIM lock / PIN set on the SIM",
        "A PIN on the SIM means a stolen or swapped SIM cannot be "
        "used in another phone without the PIN, and it makes a "
        "fraudulent in-store swap harder to complete unnoticed.",
    ),
    "app_authenticator": (
        "App authenticator enabled (not SMS 2FA)",
        "An authenticator app generates codes on your phone, not "
        "over the mobile network, so a swapped SIM cannot receive "
        "them. This is the single most effective protection.",
    ),
    "bank_alerts": (
        "Bank transaction alerts switched on",
        "Instant alerts for every debit or login mean you notice a "
        "drained account within minutes, while there is still time "
        "to freeze it.",
    ),
    "recovery_email_secured": (
        "Recovery email secured",
        "Your recovery email is the key to resetting your other "
        "accounts. A strong, unique password plus app-based 2FA on "
        "that email stops a criminal resetting everything from it.",
    ),
}

PROTECTION_KEYS = tuple(PROTECTIONS)


def protection_rating(done: int) -> str:
    """Plain-language rating for a protection score out of 4."""
    if done >= 4:
        return "Well protected"
    if done == 3:
        return "Good"
    if done == 2:
        return "Partial"
    return "Weak"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class SignalFinding:
    """One risk signal that is present, with its weight and reason."""

    key: str
    label: str
    weight: int
    reason: str


@dataclass
class RiskAssessment:
    """The full result of one risk questionnaire."""

    signals: dict[str, bool]  # each signal key -> present or not
    findings: list[SignalFinding] = field(default_factory=list)
    score: int = 0
    max_score: int = MAX_RISK_SCORE
    band: str = "LOW"
    steps: list[str] = field(default_factory=list)

    @property
    def triggered(self) -> list[str]:
        """Keys of the signals that are present."""
        return [f.key for f in self.findings]


@dataclass
class ProtectionResult:
    """The result of the protection checklist."""

    protections: dict[str, bool]  # each protection key -> in place or not
    done: int = 0
    total: int = len(PROTECTION_KEYS)
    rating: str = "Weak"
    missing: list[str] = field(default_factory=list)

    @property
    def percent(self) -> int:
        return round(100 * self.done / self.total) if self.total else 0


@dataclass
class Account:
    """One account in the fictional DEMO profile."""

    name: str  # generic label, e.g. "Demo Bank (DEMO)"
    kind: str  # bank / email / social / money / cloud
    two_fa: str  # "sms" or "app"
    note: str = ""


@dataclass
class AccountExposure:
    """One DEMO account with its exposure verdict."""

    account: Account
    exposed: bool  # True when the account relies on SMS 2FA
    verdict: str  # EXPOSED / PROTECTED
    reason: str


@dataclass
class ExposureResult:
    """The full DEMO account-exposure check."""

    accounts: list[AccountExposure] = field(default_factory=list)
    exposed_count: int = 0
    protected_count: int = 0

    @property
    def total(self) -> int:
        return len(self.accounts)


@dataclass
class FullAssessment:
    """Risk + protection + exposure combined, for one check."""

    risk: RiskAssessment
    protection: ProtectionResult
    exposure: ExposureResult


# ---------------------------------------------------------------------------
# DEMO profile (fictional data)
# ---------------------------------------------------------------------------
# *** DEMO DATA — a fictional person and fictional accounts. ***
# No real person, bank, network or organisation is named anywhere in
# this project. "Demo Bank", "Demo Email" and "Network A" are generic
# labels invented for this project, and every figure is made up. The
# profile exists only so the exposure check can be demonstrated and
# tested. Never treat it as a real person's accounts.

DEMO_PROFILE_NAME = "Demo User (DEMO)"
DEMO_NETWORK_NAME = "Network A (DEMO)"

DEMO_ACCOUNTS: list[Account] = [
    Account(
        name="Demo Bank (DEMO)",
        kind="bank",
        two_fa="sms",
        note="Login and transfers confirmed by SMS code.",
    ),
    Account(
        name="Demo Email (DEMO)",
        kind="email",
        two_fa="app",
        note="Authenticator app codes; SMS is not a recovery option.",
    ),
    Account(
        name="Demo Social (DEMO)",
        kind="social",
        two_fa="sms",
        note="Login codes sent by SMS.",
    ),
    Account(
        name="Demo Money App (DEMO)",
        kind="money",
        two_fa="sms",
        note="Payments approved by SMS code.",
    ),
    Account(
        name="Demo Cloud Storage (DEMO)",
        kind="cloud",
        two_fa="app",
        note="Authenticator app codes; recovery email secured.",
    ),
]

TWO_FA_LABELS = {
    "sms": "SMS-based 2FA",
    "app": "App-based 2FA (authenticator app)",
}


def normalise_two_fa(value: str | None) -> str:
    """Return the canonical 2FA key ("sms" or "app").

    Raises ValueError for anything else.
    """
    cleaned = str(value or "").strip().lower()
    aliases = {
        "sms": "sms",
        "text": "sms",
        "text message": "sms",
        "app": "app",
        "authenticator": "app",
        "authenticator app": "app",
        "totp": "app",
    }
    if cleaned in aliases:
        return aliases[cleaned]
    raise ValueError(
        f"Unknown 2FA method: {value!r}. Choose 'sms' or 'app'."
    )


# ---------------------------------------------------------------------------
# "What to do now" steps, per verdict band
# ---------------------------------------------------------------------------

STEPS_BY_BAND: dict[str, list[str]] = {
    "LOW": [
        "No warning sign was reported — stay alert, and work through "
        "the protection checklist below so a swap has less to grab.",
        "Switch your bank, email and social accounts from SMS 2FA to "
        "an authenticator app, where the account offers it.",
        "Set a SIM lock / PIN on your SIM and switch on bank "
        "transaction alerts if you have not already.",
        "If your phone later loses network for no reason, or SMS "
        "codes stop arriving, treat it as urgent and run this check "
        "again — then call your network.",
    ],
    "MEDIUM": [
        "Do not ignore this: one warning sign is present. Check with "
        "your network whether a new SIM was issued on your number — "
        "ask them directly, and ask them to confirm the SIM in use.",
        "Check your bank and email for logins, password changes or "
        "transactions you do not recognise, from a device you trust.",
        "Change your email password now, from a device you trust, "
        "and switch the accounts that matter most from SMS 2FA to "
        "an authenticator app.",
        "Switch on bank transaction alerts if they are off, and "
        "watch your balance closely for the next few days.",
    ],
    "HIGH": [
        "Act now — several warning signs point at a SIM swap. Call "
        "your network's customer care immediately and ask them to "
        "block the SIM and confirm whether a replacement was issued.",
        "Call your bank and ask them to freeze the account and block "
        "transfers until you confirm it is you. Do this before "
        "anything else if money has moved.",
        "From a device you trust (not the affected phone), change "
        "your email password and the passwords of your bank and "
        "social accounts, and remove SMS 2FA in favour of an "
        "authenticator app.",
        "Check your bank statement line by line and report any "
        "transaction you did not make to the bank's fraud team.",
    ],
    "VERY HIGH": [
        "Treat this as a SIM swap in progress. Call your network "
        "NOW and ask them to block the SIM immediately and restore "
        "your number to a SIM in your hands.",
        "Call your bank NOW and ask them to freeze every account "
        "and block all transfers. If money has already moved, report "
        "it as fraud at once and ask for a reference number.",
        "From a safe device, change your email password first — it "
        "is the key to resetting everything else — then your bank "
        "and social account passwords. Turn off SMS 2FA and switch "
        "to an authenticator app.",
        "Report the incident to the police and keep every message, "
        "alert and reference number. Tell your network and bank, in "
        "writing, that the swap was not authorised by you.",
        "Do not use the affected phone for banking or password "
        "resets until your network confirms the number is back on "
        "your SIM.",
    ],
}


def steps_for(band: str) -> list[str]:
    """Return the 'what to do now' steps for a verdict band."""
    if band not in STEPS_BY_BAND:
        raise ValueError(
            f"Unknown risk band: {band!r}. Choose one of: "
            + ", ".join(sorted(STEPS_BY_BAND))
            + "."
        )
    return list(STEPS_BY_BAND[band])


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------


def _normalise_flags(flags: dict | None, keys: tuple[str, ...],
                     what: str) -> dict[str, bool]:
    """Return a full True/False map for ``keys`` from user input.

    Unknown keys raise ValueError; missing keys default to False.
    """
    supplied = dict(flags or {})
    unknown = sorted(set(supplied) - set(keys))
    if unknown:
        raise ValueError(
            f"Unknown {what}: {', '.join(unknown)}. Valid {what} are: "
            + ", ".join(keys)
            + "."
        )
    return {key: bool(supplied.get(key, False)) for key in keys}


def assess_risk(signals: dict | None = None) -> RiskAssessment:
    """Score SIM-swap risk from the signals present.

    ``signals`` maps each signal key to True (present) or False
    (absent); missing keys count as absent. The score is the sum of
    the weights of the signals present, out of 120:
      0 -> LOW, 1-39 -> MEDIUM, 40-74 -> HIGH, 75+ -> VERY HIGH.
    The verdict comes from the signals alone — the protection
    checklist is reported separately and never lowers the score.

    Raises ValueError for an unknown signal key.
    """
    present = _normalise_flags(signals, SIGNAL_KEYS, "risk signal")
    findings = [
        SignalFinding(
            key=key,
            label=SIGNALS[key][0],
            weight=SIGNALS[key][1],
            reason=SIGNALS[key][2],
        )
        for key in SIGNAL_KEYS
        if present[key]
    ]
    score = sum(f.weight for f in findings)
    band = band_for(score)
    return RiskAssessment(
        signals=present,
        findings=findings,
        score=score,
        max_score=MAX_RISK_SCORE,
        band=band,
        steps=steps_for(band),
    )


def assess_protection(protections: dict | None = None) -> ProtectionResult:
    """Score the protection checklist.

    ``protections`` maps each protection key to True (in place) or
    False (not in place); missing keys count as not in place. The
    score is the count in place, out of 4.

    Raises ValueError for an unknown protection key.
    """
    in_place = _normalise_flags(protections, PROTECTION_KEYS,
                                "protection")
    done = sum(1 for value in in_place.values() if value)
    return ProtectionResult(
        protections=in_place,
        done=done,
        total=len(PROTECTION_KEYS),
        rating=protection_rating(done),
        missing=[key for key in PROTECTION_KEYS if not in_place[key]],
    )


def exposure_for(account: Account) -> AccountExposure:
    """Return the exposure verdict for one DEMO account.

    EXPOSED — the account uses SMS-based 2FA, so its login codes go
        to the SIM: a swapped SIM receives them.
    PROTECTED — the account uses an app-based authenticator, so its
        codes are generated on the phone and a swapped SIM cannot
        receive them.
    """
    two_fa = normalise_two_fa(account.two_fa)
    if two_fa == "sms":
        return AccountExposure(
            account=account,
            exposed=True,
            verdict="EXPOSED",
            reason=(
                f"{account.name} uses SMS-based 2FA (DEMO data). Its "
                "login codes are sent to the SIM, so after a SIM swap "
                "the codes arrive on the criminal's SIM instead of "
                "yours. Switch it to an authenticator app."
            ),
        )
    return AccountExposure(
        account=account,
        exposed=False,
        verdict="PROTECTED",
        reason=(
            f"{account.name} uses app-based 2FA (DEMO data). Its "
            "codes are generated by an authenticator app on your "
            "phone, so a swapped SIM cannot receive them."
        ),
    )


def check_exposure(accounts: list[Account] | None = None) -> ExposureResult:
    """Check which DEMO accounts rely on SMS 2FA and which do not.

    Defaults to the built-in DEMO profile's accounts.
    """
    chosen = list(DEMO_ACCOUNTS if accounts is None else accounts)
    checked = [exposure_for(account) for account in chosen]
    return ExposureResult(
        accounts=checked,
        exposed_count=sum(1 for item in checked if item.exposed),
        protected_count=sum(1 for item in checked if not item.exposed),
    )


def assess_all(signals: dict | None = None,
               protections: dict | None = None,
               accounts: list[Account] | None = None) -> FullAssessment:
    """Run the risk questionnaire, protection checklist and DEMO
    exposure check together and return the combined result."""
    return FullAssessment(
        risk=assess_risk(signals),
        protection=assess_protection(protections),
        exposure=check_exposure(accounts),
    )


# ---------------------------------------------------------------------------
# DEMO scenarios (fictional examples)
# ---------------------------------------------------------------------------
# *** DEMO DATA — fictional scenarios for demonstration only. ***
# Each scenario is a made-up set of signals and protections, named
# for the situation it illustrates. None of them describes a real
# person or a real SIM swap.

@dataclass
class DemoScenario:
    """One fictional risk scenario, for the --example and web UI."""

    key: str
    name: str  # always ends with "(DEMO)"
    description: str
    signals: dict[str, bool]
    protections: dict[str, bool]


DEMO_SCENARIOS: list[DemoScenario] = [
    DemoScenario(
        key="all-clear",
        name="All clear (DEMO)",
        description="No warning sign at all, and all four protections "
                    "in place. The lowest-risk picture.",
        signals={},
        protections={key: True for key in PROTECTION_KEYS},
    ),
    DemoScenario(
        key="otp-stopped",
        name="OTP codes suddenly stopped (DEMO)",
        description="SMS and OTP messages stopped arriving, but the "
                    "phone still has network and no new SIM was "
                    "issued. One warning sign on its own.",
        signals={"sms_stopped": True},
        protections={"sim_pin": True, "bank_alerts": True},
    ),
    DemoScenario(
        key="new-sim-unasked",
        name="New SIM you never asked for (DEMO)",
        description="The phone lost network for no reason, and the "
                    "network says a replacement SIM was issued that "
                    "the owner never requested.",
        signals={"network_loss": True, "new_sim": True},
        protections={"sim_pin": True, "bank_alerts": True},
    ),
    DemoScenario(
        key="swap-in-progress",
        name="Swap in progress (DEMO)",
        description="Every warning sign at once: network gone, SMS "
                    "stopped, a new SIM issued, recovery emails "
                    "arriving unasked, and strange login alerts — "
                    "with almost no protections in place.",
        signals={key: True for key in SIGNAL_KEYS},
        protections={},
    ),
]

SCENARIO_KEYS = tuple(s.key for s in DEMO_SCENARIOS)


def get_scenario(key: str) -> DemoScenario:
    """Return a DEMO scenario by its key.

    Raises ValueError for an unknown key.
    """
    cleaned = str(key or "").strip().lower().replace("_", "-")
    for scenario in DEMO_SCENARIOS:
        if scenario.key == cleaned:
            return scenario
    raise ValueError(
        f"Unknown DEMO scenario: {key!r}. Choose one of: "
        + ", ".join(SCENARIO_KEYS)
        + "."
    )


def run_scenario(key: str) -> FullAssessment:
    """Run a DEMO scenario's signals and protections through the
    full check and return the combined result."""
    scenario = get_scenario(key)
    return assess_all(scenario.signals, scenario.protections)


# The built-in example: the "new SIM you never asked for" scenario —
# two strong warning signs, a HIGH verdict, and a protection
# checklist that is only half done.
EXAMPLE_SCENARIO_KEY = "new-sim-unasked"


def example_assessment() -> FullAssessment:
    """Run the built-in DEMO example and return the combined result."""
    return run_scenario(EXAMPLE_SCENARIO_KEY)
