# SIMSwap Shield

A small tool that checks SIM-swap risk from the warning signs you
report — before a swapped SIM empties a bank account.

## The problem

A SIM swap works like this: a criminal convinces your mobile
network to move your number onto a SIM they control. Your phone
goes dead, their phone starts receiving your SMS codes, and with
those codes they reset your bank password and empty your account.
The first signs are easy to miss — a phone that suddenly has no
service, one-time codes that stop arriving, a replacement SIM you
never asked for.

There is no public tool that can check whether your SIM has been
swapped: only your network knows that. This tool does the next best
thing honestly — it adds up the warning signs you report, checks
which of a fictional DEMO profile's accounts rely on SMS codes (the
codes a swapped SIM receives), scores the protections you have in
place, and tells you in plain language what to do now.

## What it checks

| Check | Why it matters |
| --- | --- |
| Risk questionnaire (5 signals) | Sudden unexplained loss of network, SMS/OTP suddenly stopping, a new SIM issued you did not request, account recovery emails you did not ask for, unusual login alerts — each carries a weight, and the total maps to a verdict |
| DEMO account-exposure check | Which of the fictional DEMO profile's accounts (bank, email, social, money app, cloud storage) use SMS-based 2FA — exposed by a swap — and which use an app-based authenticator — protected from one |
| Protection checklist (4 items) | SIM lock/PIN set, app authenticator enabled, bank alerts on, recovery email secured — scored out of 4 |
| Alert verdict | LOW / MEDIUM / HIGH / VERY HIGH, each with plain-language "what to do now" steps |

Scoring is transparent: **risk score = the sum of the weights of
the signals present, out of 120**. Network loss and a new SIM you
never asked for weigh 30 each (the strongest signs), SMS stopping
25, unasked recovery emails 20, and unusual login alerts 15.
Verdicts: **0 → LOW, 1–39 → MEDIUM, 40–74 → HIGH, 75–120 →
VERY HIGH**. The protection score is reported separately and never
lowers the risk score — a swap can be under way even with good
protections — but it decides how much damage a swap can do.

Verdicts:

- **LOW** — no warning sign reported. Stay alert and work through
  the protection checklist.
- **MEDIUM** — one warning sign is present. Check with your network
  whether a new SIM was issued, and check your bank and email for
  activity you do not recognise.
- **HIGH** — several warning signs point at a SIM swap. Call your
  network and your bank now.
- **VERY HIGH** — treat it as a swap in progress. Block the SIM,
  freeze the bank accounts, change passwords from a safe device,
  and report it.

## Install

No dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/CyberObiX/simswap-shield.git
cd simswap-shield
```

## Run

**Command line — the built-in DEMO example (new SIM you never asked for: HIGH risk):**

```bash
python cli.py --example
```

**Command line — your own check with flags:**

```bash
python cli.py --network-loss --new-sim --sim-pin --bank-alerts
python cli.py --sms-stopped --login-alerts
```

Signal flags: `--network-loss`, `--sms-stopped`, `--new-sim`,
`--recovery-emails`, `--login-alerts`. Protection flags:
`--sim-pin`, `--app-auth`, `--bank-alerts`, `--recovery-secured`.

**Command line — a built-in DEMO scenario:**

```bash
python cli.py --scenario swap-in-progress
python cli.py --scenario all-clear
python cli.py --list-scenarios
```

Scenarios: `all-clear`, `otp-stopped`, `new-sim-unasked`,
`swap-in-progress` — all fictional.

**Command line — interactive (prompts for everything):**

```bash
python cli.py
```

**Command line — JSON output:**

```bash
python cli.py --example --json
```

**Web UI:**

```bash
python app.py
# open http://127.0.0.1:8015
```

## Example

```bash
$ python cli.py --example

DEMO example — new SIM you never asked for (DEMO scenario) (DEMO data)
================================================================

Risk score: 60/120 — verdict: HIGH
Warning signs present:
  - Recent unexplained loss of network (+30)
    Your phone suddenly shows 'No Service' or 'Emergency calls only' for no clear reason. After a swap, your old SIM stops working because the number now lives on the criminal's SIM.
  - New SIM issued recently that you did not request (+30)
    Your network tells you a replacement SIM was issued, or a new SIM was activated on your number, and you did not ask for one. This is the swap itself: the number has been moved.

Protection checklist: 2/4 in place (50%) — Partial
  [yes] SIM lock / PIN set on the SIM
  [NO] App authenticator enabled (not SMS 2FA)
        An authenticator app generates codes on your phone, not over the mobile network, so a swapped SIM cannot receive them. This is the single most effective protection.
  [yes] Bank transaction alerts switched on
  [NO] Recovery email secured
        Your recovery email is the key to resetting your other accounts. A strong, unique password plus app-based 2FA on that email stops a criminal resetting everything from it.

DEMO account exposure — Demo User (DEMO):
  [EXPOSED] Demo Bank (DEMO) — SMS-based 2FA
    Demo Bank (DEMO) uses SMS-based 2FA (DEMO data). Its login codes are sent to the SIM, so after a SIM swap the codes arrive on the criminal's SIM instead of yours. Switch it to an authenticator app.
  [PROTECTED] Demo Email (DEMO) — App-based 2FA (authenticator app)
    Demo Email (DEMO) uses app-based 2FA (DEMO data). Its codes are generated by an authenticator app on your phone, so a swapped SIM cannot receive them.
  [EXPOSED] Demo Social (DEMO) — SMS-based 2FA
    Demo Social (DEMO) uses SMS-based 2FA (DEMO data). Its login codes are sent to the SIM, so after a SIM swap the codes arrive on the criminal's SIM instead of yours. Switch it to an authenticator app.
  [EXPOSED] Demo Money App (DEMO) — SMS-based 2FA
    Demo Money App (DEMO) uses SMS-based 2FA (DEMO data). Its login codes are sent to the SIM, so after a SIM swap the codes arrive on the criminal's SIM instead of yours. Switch it to an authenticator app.
  [PROTECTED] Demo Cloud Storage (DEMO) — App-based 2FA (authenticator app)
    Demo Cloud Storage (DEMO) uses app-based 2FA (DEMO data). Its codes are generated by an authenticator app on your phone, so a swapped SIM cannot receive them.

3 of 5 DEMO account(s) rely on SMS 2FA and would be exposed by a SIM swap; 2 use an app authenticator.

What to do now (HIGH risk):
  - Act now — several warning signs point at a SIM swap. Call your network's customer care immediately and ask them to block the SIM and confirm whether a replacement was issued.
  - Call your bank and ask them to freeze the account and block transfers until you confirm it is you. Do this before anything else if money has moved.
  - From a device you trust (not the affected phone), change your email password and the passwords of your bank and social accounts, and remove SMS 2FA in favour of an authenticator app.
  - Check your bank statement line by line and report any transaction you did not make to the bank's fraud team.

This is DEMO data — the profile, accounts and scenarios are fictional. This tool cannot detect a real SIM swap. If you think one is happening, call your network and your bank at once.
```

All person, bank and network names in the examples are fictional
DEMO data — generic labels like "Demo Bank" and "Network A (DEMO)".
No real bank, network, organisation or person is named anywhere in
this project.

## Project structure

```
simswap-shield/
├── checker.py             # risk engine (all logic lives here)
├── cli.py                 # command-line interface
├── app.py                 # web UI (stdlib http.server, port 8015)
├── tests/
│   └── test_checker.py
├── requirements.txt       # empty — standard library only
├── LICENSE
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## What this cannot do

- **It cannot detect a real SIM swap.** Only a mobile network
  knows whether a SIM has been swapped on a number, and this tool
  has no access to any network's records, no connection to any
  bank, and no live data source of any kind. It only adds up the
  warning signs you report yourself.
- **All data is fictional DEMO data.** The profile ("Demo User"),
  the five accounts, the network ("Network A") and the four
  scenarios were invented for this project so the scoring and
  verdict logic can be demonstrated and tested. No real person,
  bank, network or organisation is named anywhere in this project.
- **A LOW verdict does not mean you are safe.** A swap can happen
  without any warning sign reaching you first — for example, if
  you are asleep or out of coverage when it happens. The
  protection checklist matters even when the risk score is zero.
- **It cannot block a SIM, freeze a bank account, or change a
  password for you.** Only your network and your bank can do those
  things. If you think a swap is happening, call them at once —
  do not wait for a tool to confirm it.
- **The weights are a judgement, not a measurement.** They reflect
  how strongly each sign points at a swap, and they are explained
  in full in `checker.py` — but they are not based on crime
  statistics, and a real investigation may weigh the signs
  differently.

## Notes and limits

- The risk score comes only from what you tell it. Answer honestly
  — ticking a signal you have not seen inflates the verdict, and
  leaving one out hides it.
- The exposure check covers only the five fictional DEMO accounts.
  To check your own accounts, list each one, note whether it uses
  SMS codes or an authenticator app, and switch the important ones
  to the app.
- Everything runs locally. Nothing you enter is sent anywhere.

## License

MIT — see [LICENSE](LICENSE).
