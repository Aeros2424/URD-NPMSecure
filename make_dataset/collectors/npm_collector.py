import json
import os
import re
import requests
import pandas as pd

from collectors.labels import hand_malicious_versions, label_versions
from collectors.tarball_scanner import scan_package
from synthetic import generate as synthetic

# Downloaded npm data is saved here so we don't download it twice.
CACHE_DIR = "cache"

# Scripts that npm runs automatically when a package is installed.
INSTALL_HOOKS = ("preinstall", "install", "postinstall")

# Return the npm registry's full record for one package.
#
# The record is saved in cache/ the first time, so a package is only
# downloaded once. Synthetic packages are built in memory instead.
def load_package(name):
    # Synthetic packages are generated in memory, not downloaded.
    if synthetic.is_synthetic(name):
        return synthetic.load_package(name)

    path = os.path.join(CACHE_DIR, f"cache_{name}.json")
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        os.makedirs(CACHE_DIR, exist_ok=True)
        data = requests.get(f"https://registry.npmjs.org/{name}").json()
        with open(path, "w") as f:
            json.dump(data, f)
        return data

# Return the npm usernames listed as maintainers of one version.
def maintainer_names(meta):
    names = []
    for maintainer in meta.get("maintainers") or []:
        if isinstance(maintainer, dict):
            name = maintainer.get("name")
        else:
            # Old packages store "name <email>" as plain text.
            name = str(maintainer).split("<")[0].strip()
        if name:
            names.append(name)
    return names

# Return the names of the packages one version depends on.
#
# Names (not counts) are needed so two versions can be compared to see
# which dependencies are new.
def dependency_names(meta):
    deps = meta.get("dependencies")
    # A dict gives its keys (the package names); very old versions use a list.
    return set(deps) if isinstance(deps, (dict, list)) else set()

# Turn "4.18.2" into something that sorts in version order.
def semver_key(version):
    match = re.match(r"(\d+)\.(\d+)\.(\d+)[-.]?(.*)", version)
    if not match:
        return (0, 0, 0, 0, ((1, version),))
    major, minor, patch, pre = match.groups()
    # A pre-release ("5.0.0-beta.1") sorts before its final release.
    pre_parts = tuple(
        (0, int(part)) if part.isdigit() else (1, part)
        for part in pre.split(".") if part
    )
    return (int(major), int(minor), int(patch), 0 if pre else 1, pre_parts)

# Compare every version with the one it was built on top of.
#
# The previous version is the highest lower version number that was
# already published. So 4.21.3 is compared with 4.21.2, even if 5.1.0
# was published in between.
def add_previous_version_columns(rows, versions):
    for row in rows:
        row.update({
            "prev_version":         None,
            "hours_since_prev":     None,
            "publisher_changed":    None,
            "deps_added":           None,
            "install_script_added": None,
            "maintainer_added":     None,
        })

    # True if a version runs any script at install time.
    #
    # Install-time scripts run on the user's machine automatically, which
    # is why a version that suddenly gains one is worth flagging.
    def has_install_script(row):
        return row["has_preinstall"] or row["has_install"] or row["has_postinstall"]

    dated = [row for row in rows if row["published"]]
    dated.sort(key=lambda row: pd.Timestamp(row["published"]))

    for i, row in enumerate(dated):
        key = semver_key(row["version"])
        # Versions removed from the registry have no data to compare
        # against, so they are never used as the previous version.
        older = [
            r for r in dated[:i]
            if r["version"] in versions and semver_key(r["version"]) < key
        ]
        if not older:
            continue
        prev = max(older, key=lambda r: semver_key(r["version"]))

        gap = pd.Timestamp(row["published"]) - pd.Timestamp(prev["published"])
        row["prev_version"] = prev["version"]
        row["hours_since_prev"] = round(gap.total_seconds() / 3600, 2)

        # A removed version has no metadata, so nothing else can be compared.
        if row["version"] not in versions:
            continue

        row["deps_added"] = sorted(
            dependency_names(versions[row["version"]])
            - dependency_names(versions[prev["version"]])
        )
        row["install_script_added"] = has_install_script(row) and not has_install_script(prev)

        # Left empty when either side is missing, so missing data is not
        # mistaken for a change.
        if row["publisher"] and prev["publisher"]:
            row["publisher_changed"] = row["publisher"] != prev["publisher"]
        if row["maintainers"] and prev["maintainers"]:
            row["maintainer_added"] = bool(set(row["maintainers"]) - set(prev["maintainers"]))

# Build one row per version of a package.
#
# Each row holds the registry fields, the label, the comparison with
# the previous version and the result of scanning the tarball.
def extract_rows(name):
    data = load_package(name)
    rows = []
    for version, meta in data["versions"].items():
        scripts = meta.get("scripts") or {}
        deps = meta.get("dependencies", {})
        dist = meta.get("dist", {})
        rows.append({
            "package":          name,
            "version":          version,
            "published":        data["time"].get(version),
            "has_postinstall":  "postinstall" in scripts,
            "has_preinstall":   "preinstall" in scripts,
            "n_deps":           len(deps),
            "publisher":        meta.get("_npmUser", {}).get("name"),
            # provenance: the artifact itself
            "tarball":          dist.get("tarball"),
            "shasum":           dist.get("shasum"),
            "integrity":        dist.get("integrity"),
            "attestations":     dist.get("attestations"),
            "npm_signature":    dist.get("signatures"),
            # provenance: where it was built from
            "git_head":         meta.get("gitHead"),
            "repository":       meta.get("repository", {}).get("url") if isinstance(meta.get("repository"), dict) else meta.get("repository"),
            # ground truth, filled in by label_versions() below
            "label":            None,
            "label_source":     None,
            # install-time scripts
            "has_install":      "install" in scripts,
            "install_script_text": "\n".join(str(scripts[hook]) for hook in INSTALL_HOOKS if hook in scripts),
            "maintainers":      maintainer_names(meta),
        })

    # Known malicious versions are usually removed from the registry, so
    # they have no entry in "versions". They still get a row, but only the
    # publish time is known: every other column is empty.
    for version in hand_malicious_versions(name):
        if version not in data["versions"] and version in data["time"]:
            row = {column: None for column in rows[0]}
            row.update({
                "package":   name,
                "version":   version,
                "published": data["time"][version],
            })
            rows.append(row)

    # Keep the rows in publish order.
    rows.sort(key=lambda row: row["published"] or "")

    label_versions(name, rows)
    add_previous_version_columns(rows, data["versions"])
    # Static scan of the tarball's JS files (never installs or runs them).
    scan_package(name, rows)
    return rows

# express, lodash and chalk are the original sample. The rest are packages
# with a known malicious release (see labels/hand_labels.csv).
DEFAULT_PACKAGES = (
    "express", "lodash", "chalk",
    "debug", "event-stream", "ua-parser-js", "node-ipc",
)

# Collect every version of the given packages into one table.
#
# This is the collector's single entry point: main.py calls it and
# gets the whole dataset back.
def get_dataframe(packages=DEFAULT_PACKAGES):
    all_rows = []
    for pkg in packages:
        all_rows.extend(extract_rows(pkg))
    return pd.DataFrame(all_rows)
