#!/usr/bin/env python3
# Author: al4n4n (Dadb0d)
"""Validate research metadata and rebuild the catalogs and entry citations.

Usage: python3 scripts/build_index.py [--check]
"""
import argparse
import json
import pathlib
import sys
from urllib.parse import quote

ROOT = pathlib.Path(__file__).resolve().parent.parent
LATEST_CRITICAL = 10
START, END = "<!-- research-table:start -->", "<!-- research-table:end -->"
CITE_START, CITE_END = "<!-- citation:start -->", "<!-- citation:end -->"
REPO_URL = "https://github.com/al4n4n/achilles-heel"
# GitHub code search skips files over 350 KiB, so generated Markdown stays well under that.
MAX_MARKDOWN_BYTES = 300_000


def severity(cvss):
    if cvss is None:
        return "—"
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    return "Low" if cvss > 0 else "None"


def included(d):
    names = {p.name for p in d.iterdir()}
    detection = [p for p in d.glob("detection/*") if p.is_file()]
    parts = []
    if names & {"poc.py", "poc.sh", "poc", "exploit"} or any(n.startswith("exploit") for n in names):
        parts.append("PoC")
    if any("tests" not in p.parts for p in d.rglob("*.pcap")):
        parts.append("pcap")
    for label, exts in (("Suricata", {".rules"}), ("Sigma", {".yml", ".yaml"}), ("YARA", {".yar", ".yara"})):
        if any(p.suffix in exts for p in detection):
            parts.append(label)
    if (d / "evidence").is_dir():
        parts.append("raw evidence")
    return " · ".join(parts)


def check_heading(readme, ids):
    """An entry README has one top-level heading, and it names the entry's public IDs.

    Search engines read that heading as the title of the page, so the ID has to be in it.
    """
    fenced, headings = False, []
    for line in readme.read_text().splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        elif not fenced and line.startswith("# "):
            headings.append(line)
    where = readme.relative_to(ROOT)
    if len(headings) != 1:
        sys.exit(f"{where}: expected one top-level '# ' heading, found {len(headings)}")
    for identifier in ids:
        if not identifier.islower() and identifier not in headings[0]:
            sys.exit(f"{where}: the top-level heading must name {identifier}")


def load():
    # Imported here so that sync_github.py can use this module with the standard library alone.
    from jsonschema import Draft202012Validator, FormatChecker
    schema = json.loads((ROOT / "schemas/research-entry.schema.json").read_text())
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    entries = []
    for meta in sorted(ROOT.glob("*/meta.json")):
        try:
            m = json.loads(meta.read_text())
        except ValueError as error:
            sys.exit(f"{meta.relative_to(ROOT)}: {error}")
        for error in validator.iter_errors(m):
            sys.exit(f"{meta.relative_to(ROOT)} at {error.json_path}: {error.message}")
        if not meta.with_name("README.md").is_file():
            sys.exit(f"{meta.relative_to(ROOT)} requires an entry README.md")
        check_heading(meta.with_name("README.md"), m["ids"])
        m["dir"] = meta.parent.name
        # Link the README file, not the directory: github.com/robots.txt disallows /tree/ URLs,
        # so search engines can read /blob/.../README.md but not the directory page.
        m["entry_url"] = f"{REPO_URL}/blob/main/{quote(meta.parent.name)}/README.md"
        m["included"] = included(meta.parent)
        entries.append(m)
    entries.sort(key=lambda m: m["ids"][0])
    entries.sort(key=lambda m: m["added"], reverse=True)
    return entries


def table(entries, with_severity):
    head = "| ID | Vulnerability | CVSS |" + (" Severity |" if with_severity else "") + " Included |"
    if with_severity:
        head += " Write-up |"
    rows = [head, "|" + "---|" * (head.count("|") - 1)]
    for m in entries:
        cvss = "—" if m["cvss"] is None else f"{m['cvss']:.1f}"
        sev = f" {severity(m['cvss'])} |" if with_severity else ""
        rows.append(f"| [{'; '.join(m['ids'])}]({m['dir']}/README.md) | {m['title']} | {cvss} |{sev} {m['included']} |")
        if with_severity:
            rows[-1] += f" [Article]({m['writeup']}) |" if m["writeup"] else " — |"
    return "\n".join(rows)


def readme_block(entries):
    critical = [m for m in entries if severity(m["cvss"]) == "Critical"][:LATEST_CRITICAL]
    cves = {}
    for entry in entries:
        for identifier in entry["ids"]:
            if identifier.startswith("CVE-"):
                if identifier in cves:
                    sys.exit(f"{identifier} appears in both {cves[identifier]} and {entry['dir']}")
                cves[identifier] = entry["dir"]
    groups = {}
    for identifier in sorted(cves, key=lambda value: int(value.split("-")[2])):
        year = identifier.split("-")[1]
        groups.setdefault(year, []).append(f"[{identifier}]({cves[identifier]}/README.md)")
    browse = ["<details>", f"<summary>Browse all {len(cves)} CVE IDs</summary>", ""]
    for year in sorted(groups, reverse=True):
        browse.extend([f"**{year}**", "", " ·\n".join(groups[year]), ""])
    browse.append("</details>")
    return "\n".join([
        START,
        f"The {len(critical)} most recently added critical entries (CVSS 9.0 or higher), newest first. "
        f"All {len(entries)} entries, every severity: [INDEX.md](INDEX.md).",
        "", table(critical, with_severity=False), "",
        "CVSS is the score stated in each directory's README.",
        "", *browse, "",
        END])


def index_md(entries):
    out = ["# Index", "",
           f"All {len(entries)} research entries in this repository, most recently added first.", "",
           "CVSS is the score stated in each directory's README; severity follows the CVSS v3 rating scale; "
           "\"—\" means no score is stated."]
    groups = {}
    for m in entries:
        groups.setdefault(m["added"][:4], []).append(m)
    for year, items in groups.items():
        out += ["", f"## {year}", "", table(items, with_severity=True)]
    out += ["", "---", "", "Generated by `scripts/build_index.py` from each directory's `meta.json`. Do not edit by hand."]
    return "\n".join(out) + "\n"


def replace_block(path, start, end, block, append=False):
    source = path.read_text()
    if append and start not in source and end not in source:
        return source.rstrip("\n") + "\n\n" + block + "\n"
    if source.count(start) != 1 or source.count(end) != 1 or source.index(start) > source.index(end):
        sys.exit(f"{path.relative_to(ROOT)}: expected one ordered pair of {start} and {end} markers")
    return source[:source.index(start)] + block + source[source.index(end) + len(end):]


def citation(entry):
    authors = ", ".join(entry["authors"])
    ids = ", ".join(entry["ids"])
    article = f" [Research article]({entry['writeup']})." if entry["writeup"] else ""
    return "\n".join([CITE_START, "## Cite this research", "",
                      f"> {authors}. {entry['title']} ({ids}). *achilles-heel*, added {entry['added']}. "
                      f"<{entry['entry_url']}>.{article}", CITE_END])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="exit 1 if any generated content is out of date")
    args = ap.parse_args()
    entries = load()
    readme = ROOT / "README.md"
    records = [{key: value for key, value in entry.items() if key != "included"} for entry in entries]
    catalog = {"schema_version": 2, "entries": records}
    outputs = {
        readme: replace_block(readme, START, END, readme_block(entries)),
        ROOT / "INDEX.md": index_md(entries),
        ROOT / "index.json": json.dumps(catalog, ensure_ascii=False, indent=2) + "\n",
    }
    for entry in entries:
        path = ROOT / entry["dir"] / "README.md"
        outputs[path] = replace_block(path, CITE_START, CITE_END, citation(entry), append=True)
    for path, content in outputs.items():
        if path.suffix == ".md" and len(content.encode()) > MAX_MARKDOWN_BYTES:
            sys.exit(f"{path.relative_to(ROOT)} is over {MAX_MARKDOWN_BYTES} bytes: GitHub code search skips "
                     "files over 350 KiB, so split it (INDEX.md can be split by year)")
    stale = [p for p, content in outputs.items() if not p.exists() or p.read_text() != content]
    names = ", ".join(str(p.relative_to(ROOT)) for p in stale)
    if args.check:
        if stale:
            sys.exit(f"out of date: {names} (run python3 scripts/build_index.py)")
        print("up to date")
        return
    for path in stale:
        path.write_text(outputs[path])
    print(f"{len(entries)} entries; updated: {names or 'nothing'}")


if __name__ == "__main__":
    main()
