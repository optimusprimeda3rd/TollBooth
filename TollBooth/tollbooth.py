import argparse
import json
import re
import sys
import urllib.request

API = "https://api.osv.dev/v1/query"
LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


def read_text(path):
    with open(path, "rb") as f:
        data = f.read()
    # PowerShell's "pip freeze > file" can produce UTF-16
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return data.decode(encoding)


def parse(text):
    """Return (packages, skipped). A package is (name, version or None)."""
    packages, skipped = [], []
    for raw in text.replace("\\\r\n", " ").replace("\\\n", " ").splitlines():
        line = re.sub(r"(^|\s)#.*", "", raw).split(" --")[0].strip()
        if not line:
            continue
        spec = line.split(";")[0].strip()  # drop environment markers
        match = LINE.match(spec)
        rest = match.group(2).strip() if match else ""
        if not match or (rest and rest[0] not in "=<>!~"):
            skipped.append(line)  # options, links, -r includes
            continue
        pin = re.fullmatch(r"===?\s*([A-Za-z0-9.+!\-_]+)", rest)
        packages.append((match.group(1), pin.group(1) if pin else None))
    return packages, skipped


def query(name, version):
    """Ask the OSV database for known vulnerabilities."""
    vulns, token = [], None
    while True:
        body = {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
        if token:
            body["page_token"] = token
        request = urllib.request.Request(
            API, json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.load(response)
        vulns += data.get("vulns", [])
        token = data.get("next_page_token")
        if not token:
            return vulns


def normal(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def summarise(name, vulns):
    """Merge records that share an ID or alias, and collect fixed versions."""
    groups = []
    for v in vulns:
        if v.get("withdrawn"):
            continue
        group = {"ids": {v["id"], *v.get("aliases", [])}, "summary": v.get("summary", ""),
                 "fixed": {e["fixed"]
                           for a in v.get("affected", [])
                           if normal(a.get("package", {}).get("name", "")) == normal(name)
                           for r in a.get("ranges", []) if r.get("type") == "ECOSYSTEM"
                           for e in r.get("events", []) if "fixed" in e}}
        for other in [g for g in groups if g["ids"] & group["ids"]]:
            group["ids"] |= other["ids"]
            group["fixed"] |= other["fixed"]
            group["summary"] = group["summary"] or other["summary"]
            groups.remove(other)
        groups.append(group)
    return [{"id": sorted(g["ids"], key=lambda i: (not i.startswith("CVE"), i))[0],
             "summary": g["summary"], "fixed": sorted(g["fixed"])} for g in groups]


def main():
    parser = argparse.ArgumentParser(description="Check dependencies for known risks.")
    parser.add_argument("file", nargs="?", default="requirements.txt")
    parser.add_argument("--output", help="also save a JSON report here")
    args = parser.parse_args()
    try:
        packages, skipped = parse(read_text(args.file))
    except (OSError, UnicodeError) as error:
        print(f"Cannot read {args.file}: {error}")
        return 2

    report, vulnerable, unpinned, failed = [], 0, 0, 0
    for name, version in packages:
        entry = {"package": name, "version": version}
        if version is None:
            unpinned += 1
            entry["status"] = "unpinned"
            print(f"[UNPINNED] {name}: no exact version, not checked")
        else:
            try:
                found = summarise(name, query(name, version))
            except (OSError, ValueError) as error:
                failed += 1
                entry["status"] = "check failed"
                print(f"[ERROR] {name} {version}: {error}")
            else:
                vulnerable += bool(found)
                entry["status"] = "vulnerable" if found else "no known issues"
                entry["vulnerabilities"] = found
                print(f"[{'VULNERABLE' if found else 'OK'}] {name} {version}")
                for v in found:
                    fixed = ", ".join(v["fixed"]) or "none listed"
                    print(f"    {v['id']}  {v['summary']}\n    fixed in: {fixed}")
        report.append(entry)
    for line in skipped:
        print(f"[SKIPPED] {line}")

    print(f"\n{len(packages)} package(s): {vulnerable} vulnerable, {unpinned} unpinned, "
          f"{failed} failed, {len(skipped)} line(s) skipped.")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as out:
            json.dump({"packages": report, "skipped": skipped}, out, indent=2)
    if vulnerable:
        return 1
    return 2 if failed or unpinned or skipped or not packages else 0


if __name__ == "__main__":
    sys.exit(main())
