#!/usr/bin/env python3
"""Prints the OpenSSH version in each distro's latest stable and edge releases."""
import argparse
import datetime
import gzip
import io
import json
import re
import sys
import tarfile
import urllib.request

MARKS = (((10, 7), "**"), ((10, 6), "+"))
AL2023 = "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list"
AL2027 = "https://docs.aws.amazon.com/linux/al2027/release-notes/"
WOLFI = "https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "retirement-check"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def key(version):
    return tuple(int(n) for n in re.findall(r"\d+", version))


def newest(versions):
    return max(versions, key=key, default=None)


def latest_release(product):
    today = datetime.date.today().isoformat()
    cycles = json.loads(get(f"https://endoflife.date/api/{product}.json"))
    return newest(c["cycle"] for c in cycles if c.get("releaseDate", "9999") <= today)


def repology():
    repos = {}
    for pkg in json.loads(get("https://repology.org/api/v1/project/openssh")):
        repos.setdefault(pkg["repo"], []).append(pkg["version"])
    return {repo: newest(v) for repo, v in repos.items()}


def al2023():
    base = get(AL2023).decode().strip().rstrip("/")
    repomd = get(f"{base}/repodata/repomd.xml").decode()
    primary = re.search(r"repodata/[^\"]*primary\.xml\.gz", repomd).group()
    xml = gzip.decompress(get(f"{base}/{primary}")).decode()
    return newest(re.findall(r"<name>openssh</name>.*?ver=\"([^\"]+)\"", xml, re.S))


def al2027():
    toc = get(AL2027 + "toc-contents.json").decode()
    pages = sorted(set(re.findall(r"relnotes-2027[0-9.]*\.html", toc)), key=key, reverse=True)
    for page in pages:
        found = re.findall(r"openssh-(\d+\.\d+p\d+)-\d+\.amzn2027", get(AL2027 + page).decode())
        if found:
            return newest(found)
    return None


def wolfi():
    with tarfile.open(fileobj=io.BytesIO(get(WOLFI)), mode="r:gz") as tar:
        index = tar.extractfile("APKINDEX").read().decode()
    return newest(re.findall(r"^P:openssh\nV:(\S+)", index, re.M))


def row(distro, latest, version, edge, edge_version):
    def cell(v):
        if v is None:
            return "not checked"
        mark = next((m for need, m in MARKS if key(v)[:2] >= need), "")
        return f"{v} {mark}".rstrip()

    return (distro, latest, cell(version), edge, cell(edge_version) if edge != "-" else "-")


def render(rows, markdown):
    table = [("Distro", "Latest stable", "OpenSSH", "Edge", "OpenSSH"), *rows]
    widths = [max(len(r[i]) for r in table) for i in range(len(table[0]))]
    if markdown:
        table.insert(1, tuple("-" * w for w in widths))
    for r in table:
        line = (" | " if markdown else "  ").join(c.ljust(w) for c, w in zip(r, widths))
        print(f"| {line} |" if markdown else line.rstrip())


def attempt(fn):
    try:
        return fn()
    except Exception as err:
        print(f"warning: {err}", file=sys.stderr)
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--markdown", action="store_true", help="print Markdown tables")
    markdown = parser.parse_args().markdown
    rows = []
    repos = attempt(repology) or {}

    def version_of(repo_prefix, release):
        return repos.get(repo_prefix + release.replace(".", "_")) if release else None

    def check(distro, product, prefix, edge, edge_repo):
        release = attempt(lambda: latest_release(product))
        rows.append(row(distro, release or "?", version_of(prefix, release), edge, repos.get(edge_repo)))

    latest_al = attempt(lambda: latest_release("amazon-linux"))
    source = {"2023": al2023, "2027": al2027}.get(latest_al)
    version = attempt(source) if source else None
    rows.append(row("Amazon Linux", latest_al or "?", version, "2027", attempt(al2027)))

    check("Debian", "debian", "debian_", "unstable", "debian_unstable")

    ubuntu = attempt(lambda: latest_release("ubuntu"))
    devel = newest(
        r for r in repos
        if ubuntu and re.fullmatch(r"ubuntu_\d+_\d+", r) and key(r) > key(ubuntu)
    )
    rows.append(row(
        "Ubuntu", ubuntu or "?", version_of("ubuntu_", ubuntu),
        devel.removeprefix("ubuntu_").replace("_", ".") if devel else "devel",
        repos.get(devel) if devel else None))

    check("Fedora", "fedora", "fedora_", "rawhide", "fedora_rawhide")
    check("Alpine", "alpine-linux", "alpine_", "edge", "alpine_edge")
    check("NixOS", "nixos", "nix_stable_", "unstable", "nix_unstable")
    rows.append(row("Arch", "rolling", repos.get("arch"), "rolling", repos.get("arch")))

    version = attempt(wolfi)
    rows.append(row("Wolfi", "rolling", version, "rolling", version))

    render(rows, markdown)
    print("\n`+` supports ssh-mldsa44-ed25519 (10.6).")
    print("`**` also supports ssh-mldsa87-p384 (10.7 or later).")


if __name__ == "__main__":
    main()
