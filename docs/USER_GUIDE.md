# Flambe User Guide

**Version:** 0.2.0  
**Platform:** Flambe, at the address your administrator gives you (by default `https://<server>:4443`)  
**Audience:** Everyone with an account: Viewer, Developer, Analyst and Admin

---

## Who This Guide Is For

Flambe reads the SBOMs for our applications and tells us which ones carry a vulnerable library, what version fixes it, and how urgent it is. An SBOM is an inventory, not an answer. Flambe is the part that turns the inventory into a list we can act on.

Every role is covered here. Viewers start at [Part 1](#part-1-all-users). Developers add [Part 2](#part-2-developers-sending-sboms). Analysts add [Part 3](#part-3-analysts-working-the-queue). Running the server, accounts and tokens are in the [Administrator Guide](ADMIN_GUIDE.md).

You do not need a security background to use Flambe. Terms are explained where they come up, and there is a short [glossary](#glossary) at the end.

---

## Table of Contents

**Part 1: All Users**
1. [Signing In](#1-signing-in)
2. [The Dashboard](#2-the-dashboard)
3. [The Queue](#3-the-queue)
4. [Apps](#4-apps)
5. [Reading a Finding](#5-reading-a-finding)
6. [How Priority Is Set](#6-how-priority-is-set)
7. [Search: Who Has It?](#7-search-who-has-it)
8. [Exporting](#8-exporting)
9. [Your Account](#9-your-account)

**Part 2: Developers, Sending SBOMs**
10. [What Flambe Accepts](#10-what-flambe-accepts)
11. [Uploading on the App Page](#11-uploading-on-the-app-page)
12. [From a GitHub Pipeline](#12-from-a-github-pipeline)
13. [The Command Line](#13-the-command-line)
14. [Failing a Build on Priority](#14-failing-a-build-on-priority)

**Part 3: Analysts, Working the Queue**
15. [Accepting a Risk](#15-accepting-a-risk)
16. [Marking a False Positive](#16-marking-a-false-positive)
17. [Reopening and Notes](#17-reopening-and-notes)
18. [What Flambe Closes on Its Own](#18-what-flambe-closes-on-its-own)

[Glossary](#glossary)

---

# Part 1: All Users

## 1. Signing In

Your administrator creates your account and gives you a temporary password, once. Sign in with your username and that password.

**The first time,** Flambe asks you to set up an authenticator app before anything else opens. Scan the QR code with Microsoft Authenticator, or any app that makes six-digit codes (TOTP), then type the code it shows and choose **Turn on MFA**. If you can't scan, the page shows the key to type in by hand.

**Every time after,** you sign in with your password and then a code from that app. A code works once; if you're too quick on the second try, wait for the next one.

**Then change the temporary password** on [Your Account](#9-your-account). Flambe does not force it, but the temporary one was shown on someone else's screen.

### If something goes wrong

| What you see | What it means | What to do |
|---|---|---|
| Sign-in refused after several tries | Five wrong passwords or codes lock the account for 15 minutes | Wait, or ask an admin to unlock it |
| New phone, lost phone, or the codes never work | Your authenticator is gone or out of step | Ask an admin to reset your MFA. You enrol again at next sign-in |
| Signed out in the middle of work | Sessions end after 60 minutes idle, or 8 hours total | Sign in again |

---

## 2. The Dashboard

The Dashboard is the home page. It answers three questions in one screen: what do we have, what needs attention, and how long have open findings waited. Every number on it links to the list behind it.

**The tiles across the top:**

| Tile | Shows |
|---|---|
| **Open findings** | Everything open, with the P1, P2 and P3 counts |
| **On CISA KEV** | Open findings someone is already exploiting, and how many are past CISA's due date |
| **Median age, open** | Half of open findings are older than this. The oldest is shown under it |
| **Last 30 days** | New findings, and how many newer SBOMs or advisories closed |
| **Accepted risk** | How many, how many are past their agreed expiry, and how many are now on KEV |
| **Apps tracked** | How many, how many are stale, and any that never sent an SBOM |

A tile with a pink edge has something in it that needs a person.

**Needs attention** lists only what is true now and won't fix itself: KEV findings past CISA's due date, accepted risks that went onto KEV or past their expiry, a failing or late feed, stale apps, apps that never sent an SBOM, and apps whose SBOMs leave more than one package in ten unresolved. When the list is empty, it says so.

**How long findings have been open** is a table of open findings by priority and age: 0–7 days, 8–30, 31–90, 91–180, and over 180. Darker cells hold more; the count is always printed. Choose a number to open the Queue filtered to exactly those findings.

**Open findings, last 12 weeks** is the open count at the end of each week, rebuilt from every finding's history. Hover a point for the week and the count, or open **Show as a table**. A line that only climbs means findings arrive faster than owners fix them.

The rest of the page: **On CISA KEV** (soonest due first), **Longest open** (the ten oldest open P1–P3), **By app** (worst first), **Recent SBOMs**, and **Feeds**, which shows when the worker last pulled each source. Findings are only as current as the feeds.

---

## 3. The Queue

The Queue holds every open finding across every app, sorted by priority, then by the KEV due date, then by age. The tab title leads with the KEV count, such as `(3 KEV) Flambe · Queue`, so you can see it from another tab.

A **finding** is one vulnerability in one package in one app. If two apps carry the same vulnerable library, that is two findings, because two teams have to fix it.

### Filters

| Filter | Shows |
|---|---|
| **App** | One app |
| **Owner** | Matches the owning team or owner email |
| **Priority** | That priority and everything more urgent. "P2 and above" shows P1 and P2 |
| **Status** | Open (the default), risk accepted, false positive, or closed |
| **KEV only** | Only findings on CISA's Known Exploited Vulnerabilities list |
| **Text** | Matches package names, advisory ids and app names |

Choose **Filter** to apply them. When you arrive from a Dashboard cell, a note above the filters says which priority and age you're looking at; **Clear** removes it. **CSV** downloads what the filters show. **Previous** and **Next** page through long lists.

---

## 4. Apps

**Apps** lists every application Flambe tracks.

| Column | Meaning |
|---|---|
| **App** | Name, with a marker if it is internet-facing |
| **Owner** | The team that owns the fix |
| **Source** | Where its SBOMs come from: `github`, `vendor` or `scanner` |
| **Open findings** | Count of open findings |
| **KEV** | How many of those are on KEV |
| **Worst** | The most urgent priority among them |
| **Last SBOM** | How long since Flambe last heard from it. **stale** means longer than the app is expected to go, seven days unless an admin set otherwise |

A stale app is not a clean app. It means we don't know. Uploading the same SBOM again counts as a check-in and clears **stale**, because it tells Flambe nothing changed.

### The app page

Choose an app to see its open and accepted findings, and **SBOM versions**: every SBOM it has ever sent, with the date, the package count, what changed from the one before, the tool that made it, and who uploaded it. **Download** returns the original file exactly as received. Flambe never overwrites an SBOM.

The header shows the source, the criticality (1 to 4) and whether the app is internet-facing. Internet-facing changes priority (see [§6](#6-how-priority-is-set)). Criticality is recorded for the owners' benefit; it does not change priority today.

---

## 5. Reading a Finding

Choose a finding anywhere in Flambe to open it.

| Section | What it tells you |
|---|---|
| **Why this priority** | One line naming the rule that set the priority, with the numbers. For example, "CVSS 9.8 with a fixed version available." |
| **Package / Installed / Fixed in** | What the app carries, and the first version that fixes it. Blank **Fixed in** means no fixed release exists yet |
| **CISA KEV** | Whether it's on KEV, and CISA's due date |
| **Aliases** | Other ids for the same flaw. OSV often publishes one flaw as both a GHSA and a PYSEC record; Flambe folds them into one finding and prefers the GHSA id |
| **Summary / Published / Advisory** | From the advisory. **Advisory** links to its page on osv.dev |
| **First seen / Last seen** | The first and latest SBOM that showed it |
| **Actions** | Analysts only; see [Part 3](#part-3-analysts-working-the-queue) |
| **History** | Every change to the finding: who, when, from what to what, and why |

---

## 6. How Priority Is Set

Every finding is scored the moment its SBOM arrives, and scored again whenever KEV, EPSS or the advisory changes. Nobody sets priority by hand. The rules are kept short on purpose, so anyone can explain a ranking to an app owner in one breath.

| Priority | Rule |
|---|---|
| **P1** | On CISA KEV. Or an EPSS percentile of 95% or more, on an internet-facing app |
| **P2** | CVSS 7.0 or more with a fixed version available. Or an EPSS percentile of 90% or more |
| **P3** | Any other known vulnerability |
| **P4** | Outdated with no known vulnerability. Not in this release |

The first rule that matches wins. The thresholds are the defaults; your administrator can tune them.

**What the three numbers mean:**

- **KEV** is CISA's list of vulnerabilities seen exploited in real attacks. If it's on KEV, someone is already using it. Flambe checks the list every six hours.
- **EPSS** is FIRST's daily estimate of how likely a vulnerability is to be exploited in the next 30 days. Flambe uses the percentile: 95% means more likely than 95% of all scored vulnerabilities. Flambe loads it once a day. When an advisory lists several CVEs, Flambe uses the highest.
- **CVSS** is the severity score, 0 to 10, computed from the advisory's own CVSS vector. Some advisories publish no vector, and those findings have no CVSS score. That does not mean low severity. It means unscored, and they rank on KEV and EPSS alone.

A priority can change without anyone touching the finding. A KEV listing makes it P1 overnight. A quiet EPSS drop can take it from P2 to P3. The **History** shows each change.

---

## 7. Search: Who Has It?

This is the "new CVE just dropped" screen. Type a package name, a purl, a CVE id or a GHSA id in the box at the top of any page, or on **Search**.

Flambe answers from every app's **current** SBOM: which apps carry it right now, which version, and how many open findings sit on that package. Older SBOMs are not searched, because a package that was removed is not our problem today.

If nothing comes back, Flambe says "No app's current SBOM carries a match." That answer is only as good as the SBOMs. Check **Apps** for anything **stale** before you report all-clear.

---

## 8. Exporting

**CSV** on the Queue and on Search downloads what you see, with your filters applied. Open CSV files from Flambe in a spreadsheet with care: package names and advisory text come from outside sources, and a cell that starts with `=`, `+`, `-` or `@` can run as a formula. If your spreadsheet asks whether to enable content or update links, say no.

---

## 9. Your Account

**Your account** (top right) changes your password. Passwords must be at least 14 characters. A long phrase is easier to remember than a short jumble, and harder to guess.

---

# Part 2: Developers, Sending SBOMs

A Developer can do everything a Viewer can, plus upload SBOMs for the apps an admin has attached them to. Pipelines use an app token instead of a person's account; see [§12](#12-from-a-github-pipeline).

## 10. What Flambe Accepts

- **SPDX 2.2 or 2.3** in JSON
- **SPDX 3.0** in JSON-LD (the `@graph` form), including what Microsoft `sbom-tool` produces
- Up to **50 MB**

CycloneDX is refused with a plain message, for now. Convert it to SPDX first.

Flambe matches packages by their **purl**, the package URL that says which ecosystem a package comes from (`pkg:pypi/requests@2.32.4`). When a package has no purl, Flambe tries to build one. When it can't, the package is kept as inventory but marked **unresolved**, and nothing can match it. Each SBOM version shows its unresolved count. A high count means the SBOM tool isn't recording purls, and the app may carry findings Flambe can't see.

The app itself, named at the top of the SBOM, is not counted as one of its own dependencies.

**Sending the same file twice is fine.** Flambe records the check-in and stores nothing new.

## 11. Uploading on the App Page

Open the app, choose the file under **Upload SPDX 2.2, 2.3 or 3.0 JSON**, and choose **Upload**. Findings appear as soon as the upload finishes, with one exception. The first SBOM from a new ecosystem, say the first Go app, makes the worker load Go's advisories first. Those findings show up a few minutes later.

## 12. From a GitHub Pipeline

For apps built on GitHub, an admin gives the repository a per-app token, and a workflow sends the dependency graph to Flambe on every merge to `main` and once a week, so quiet repositories don't go stale. The workflow is `deploy/github-action-sbom.yml` in Flambe's repository. Copy it into the app's repository as `.github/workflows/flambe-sbom.yml`, then:

1. Set `APP` in the file to the app's short name in Flambe.
2. Add a repository **variable** `FLAMBE_URL`, the Flambe address.
3. Add a repository **secret** `FLAMBE_TOKEN`, the app's ingest token from your admin.

The runner has to be able to reach Flambe. On our own network, that usually means a self-hosted runner.

An app token can upload SBOMs for that one app and do nothing else. If it leaks, the damage is a false SBOM for one app, and the admin revokes it.

## 13. The Command Line

The `flambe` command talks to the same API the web pages use. Install it from Flambe's repository (`pip install ./`), then set two environment variables:

```sh
export FLAMBE_URL=https://flambe.example.org:4443
export FLAMBE_TOKEN=flb_...        # a personal token, or an app's ingest token
```

| Command | Does |
|---|---|
| `flambe ingest --app payroll sbom.spdx.json` | Uploads an SBOM |
| `flambe findings --app payroll --min-priority P2` | Lists open findings at P2 or above |
| `flambe findings --kev --csv > kev.csv` | Every open KEV finding, as CSV |
| `flambe findings --status risk_accepted` | Accepted risks instead of open findings |
| `flambe who-has CVE-2021-44228` | Which apps carry it right now |
| `flambe who-has pkg:maven/org.apache.logging.log4j/log4j-core` | Same, by purl |

Add `--json` to any command for the raw API response. The API is documented at `/api/docs` on the Flambe server.

## 14. Failing a Build on Priority

```sh
flambe ingest --app payroll sbom.spdx.json --fail-on P1
```

`--fail-on` uploads the SBOM, then reads the app's open findings from the upload's own answer. An app's ingest token is enough.

| Exit code | Meaning |
|---|---|
| **0** | Uploaded, and nothing open at that priority or above |
| **2** | Uploaded, and the app has open findings at that priority or above |
| **3** | Uploaded, but Flambe could not give complete counts, so the gate cannot say it passed |
| **1** | The upload itself failed; the message says why |

Exit 3 is deliberate. The usual cause is the first SBOM for a new ecosystem, while its advisories are still loading. Run it again in a few minutes. A gate that can't see should not wave the build through.

Accepted risks and false positives do not count against the gate. Only open findings do.

---

# Part 3: Analysts, Working the Queue

Analysts can do everything above for every app, and change a finding's status. Every action needs a reason, lands in the finding's **History**, and goes in the audit log with your name. Nothing is deleted.

## 15. Accepting a Risk

Use **Accept risk** when the owner can't fix it yet and the business has agreed to carry it. Give a **Reason**, the agreement and who made it, and an **Until** date in the future. The finding leaves the open Queue and shows under the app's accepted findings.

**Know this before you rely on the date.** In this release Flambe records the expiry but does not act on it. An accepted risk stays accepted past its date, and it stays accepted if the flaw later lands on KEV. Until that is fixed, the Dashboard counts accepted risks past their date or now on KEV under **Needs attention**. Review those weekly and reopen what no longer holds. This is tracked as a known issue (H3 in the code review).

## 16. Marking a False Positive

Use **Mark false positive** when the finding is wrong: the vulnerable code isn't in the build, the SBOM misnamed the package, or the advisory's version range is wrong. Say which in the **Reason**, specifically enough that someone reading it next year agrees.

"Not exploitable in our setup" is not a false positive. The library is vulnerable; we've decided to carry it. That is an accepted risk, with an expiry date.

## 17. Reopening and Notes

**Reopen** puts an accepted risk or false positive back in the Queue. A reason is optional but worth giving.

**Add a note** records something without changing the status: the owner's ticket number, a call with the vendor, a workaround in place.

## 18. What Flambe Closes on Its Own

You can't close a finding by hand. Flambe closes it, with a reason, when the data shows the problem is gone:

| Reason | When |
|---|---|
| `fixed_in_new_sbom` | A newer SBOM shows a fixed version |
| `package_removed` | A newer SBOM no longer has the package |
| `advisory_withdrawn` | The advisory was withdrawn |
| `duplicate_alias` | The same flaw was already tracked under another id |

If a later SBOM rolls the fix back, the same finding reopens, with its history intact. That's on purpose: a regression should look like a regression, not a new problem.

---

## Glossary

| Term | Meaning |
|---|---|
| **SBOM** | Software Bill of Materials: the list of every library inside an application, with versions |
| **SPDX** | A standard format for SBOMs, maintained by the Linux Foundation |
| **purl** | Package URL, a standard way to name a package and its ecosystem, such as `pkg:npm/lodash@4.17.21` |
| **Finding** | One vulnerability in one package in one app |
| **Advisory** | A published record of a vulnerability: which package, which versions, what fixes it. Flambe reads them from OSV |
| **OSV** | Open Source Vulnerabilities, Google's open database of advisories across ecosystems ([osv.dev](https://osv.dev)) |
| **CVE / GHSA** | Advisory ids. CVE is the industry-wide id; GHSA is GitHub's |
| **KEV** | CISA's Known Exploited Vulnerabilities catalog ([cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)) |
| **EPSS** | Exploit Prediction Scoring System, FIRST's daily estimate of exploitation likelihood ([first.org/epss](https://www.first.org/epss)) |
| **CVSS** | Common Vulnerability Scoring System, severity from 0 to 10 ([first.org/cvss](https://www.first.org/cvss)) |
| **Ecosystem** | A package world: PyPI for Python, npm for JavaScript, Maven for Java, and so on |
| **Stale** | An app that hasn't sent an SBOM in longer than expected |
| **Unresolved** | A package Flambe couldn't identify well enough to match against advisories |
