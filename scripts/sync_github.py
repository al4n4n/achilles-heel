#!/usr/bin/env python3
# Author: al4n4n (Dadb0d)
"""Keep what GitHub search reads about this repository in step with the catalog.

  about     the newest CVE IDs as repository topics and at the end of the description
  releases  one GitHub release per entry, named after it

Usage: python3 scripts/sync_github.py {about,releases} [--dry-run]

Calls the GitHub API through the gh CLI, as whoever gh is logged in as (GH_TOKEN in CI).
"about" needs repository Administration write access; "releases" needs Contents write.
Without --dry-run it runs only from a clean checkout of the commit on main.

It reads index.json, which the check workflow keeps in step with the metadata, and uses only
the standard library: the job that holds a token must not run code installed from PyPI.
"""
import argparse
import json
import re
import subprocess
import sys
import time

from build_index import REPO_URL, ROOT, included, severity

REPO = REPO_URL.removeprefix("https://github.com/")
MAX_TOPICS = 20  # GitHub's limit per repository
MAX_DESCRIPTION = 350  # GitHub's limit, in characters
DESCRIPTION_CVES = 8
LATEST = "Latest: "
CVE_TOPIC = re.compile(r"cve-\d{4}-\d{4,}")
# A tag named exactly like an entry directory makes `git log <directory>` ambiguous and makes
# `git checkout <directory>` switch to the tag, so release tags carry a prefix.
TAG_PREFIX = "research-"


def gh(method, path, body=None):
    command = ["gh", "api", "--method", method, path] + ([] if body is None else ["--input", "-"])
    result = subprocess.run(command, input=None if body is None else json.dumps(body), capture_output=True, text=True)
    if result.returncode:
        sys.exit(f"gh api {method} {path}: {result.stderr.strip() or result.stdout.strip()}")
    return json.loads(result.stdout) if result.stdout.strip() else None


def require_published_checkout():
    """Publishing from a tree that holds unmerged entries would announce them, so refuse."""
    def git(*args):
        return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout.strip()
    if git("status", "--porcelain"):
        sys.exit("the working tree has uncommitted or untracked files: publish from a clean checkout of main")
    if git("rev-parse", "HEAD") != gh("GET", f"repos/{REPO}/commits/main")["sha"]:
        sys.exit("HEAD is not the commit on main: publish from a clean checkout of main")


def load():
    """The published entries, newest first, as the catalog lists them."""
    catalog = json.loads((ROOT / "index.json").read_text())
    return [dict(entry, included=included(ROOT / entry["dir"])) for entry in catalog["entries"]]


def plan_about(entries, topics, description):
    """The topics and description the repository should have.

    Topics and description text set by hand are kept. Only the CVE topics and the
    "Latest: ..." end of the description are replaced, newest entries first.
    """
    cves = [identifier for entry in entries for identifier in entry["ids"] if identifier.startswith("CVE-")]
    kept = [topic for topic in topics if not CVE_TOPIC.fullmatch(topic)]
    wanted_topics = kept + [cve.lower() for cve in cves[:max(0, MAX_TOPICS - len(kept))]]
    base = re.split(rf"(?:^|\s){LATEST}", description)[0].rstrip()
    latest = []
    for cve in cves[:DESCRIPTION_CVES]:
        if len(f"{base} {LATEST}" + ", ".join(latest + [cve])) > MAX_DESCRIPTION:
            break
        latest.append(cve)
    wanted_description = f"{base} {LATEST}{', '.join(latest)}".strip() if latest else base
    return wanted_topics, wanted_description


def sync_about(entries, dry_run):
    topics = gh("GET", f"repos/{REPO}/topics")["names"]
    description = gh("GET", f"repos/{REPO}")["description"] or ""
    wanted_topics, wanted_description = plan_about(entries, topics, description)
    changed = False
    if set(wanted_topics) != set(topics):
        changed = True
        print("topics:", " ".join(wanted_topics))
        if not dry_run:
            gh("PUT", f"repos/{REPO}/topics", {"names": wanted_topics})
    if wanted_description != description:
        changed = True
        print("description:", wanted_description)
        if not dry_run:
            gh("PATCH", f"repos/{REPO}", {"description": wanted_description})
    return changed


def release(entry):
    """The tag, name and notes of an entry's release, all taken from its metadata and files."""
    public = [identifier for identifier in entry["ids"] if not identifier.islower()]
    name = (" / ".join(public) + ": " if public else "") + entry["title"]
    if entry["included"]:
        name += f" ({entry['included'].replace(' · ', ', ')})"
    cvss = "not stated" if entry["cvss"] is None else f"{entry['cvss']:.1f} ({severity(entry['cvss'])})"
    notes = [f"- **Affected product:** {entry['affected_product']}", f"- **CVSS:** {cvss}"]
    if entry["included"]:
        notes.append(f"- **Included:** {entry['included']}")
    notes.append(f"- **Research entry:** [{entry['dir']}/README.md]({entry['entry_url']})")
    if entry["writeup"]:
        notes.append(f"- **Write-up:** <{entry['writeup']}>")
    notes += [
        f"- **Added:** {entry['added']}",
        "",
        f"For learning and defense only: read the [disclaimer]({REPO_URL}/blob/main/DISCLAIMER.md). "
        "The entry on `main` is the current version. "
        "This tag marks the repository on the day the release was published.",
    ]
    return TAG_PREFIX + entry["dir"], name, "\n".join(notes)


def sync_releases(entries, dry_run):
    existing, page = {}, 1
    while True:
        batch = gh("GET", f"repos/{REPO}/releases?per_page=100&page={page}")
        existing.update({found["tag_name"]: found for found in batch})
        if len(batch) < 100:
            break
        page += 1
    changed = False
    for entry in reversed(entries):  # oldest first, so the newest entry ends up as the latest release
        tag, name, notes = release(entry)
        current = existing.get(tag)
        if current is None:
            action, method, path = "create", "POST", f"repos/{REPO}/releases"
            body = {"tag_name": tag, "name": name, "body": notes}
        elif (current["name"], (current["body"] or "").replace("\r\n", "\n")) != (name, notes):
            action, method, path = "update", "PATCH", f"repos/{REPO}/releases/{current['id']}"
            body = {"name": name, "body": notes}
        else:
            continue
        changed = True
        print(f"{action} {tag}: {name}")
        if not dry_run:
            gh(method, path, body)
            time.sleep(1)  # GitHub asks for a pause between requests that create content
    return changed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["about", "releases"])
    ap.add_argument("--dry-run", action="store_true", help="print what would change and change nothing")
    args = ap.parse_args()
    if not args.dry_run:
        require_published_checkout()
    changed = {"about": sync_about, "releases": sync_releases}[args.what](load(), args.dry_run)
    if not changed:
        print("nothing to change")


if __name__ == "__main__":
    main()
