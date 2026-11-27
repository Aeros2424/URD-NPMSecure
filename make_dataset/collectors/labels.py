# Ground-truth labels, filled in three tiers.
#
# 1. Hand list (labels/hand_labels.csv): known malicious versions, with the
#    advisory id as the source.
# 2. Assumed benign: versions of a popular package that are old enough and
#    have no malware advisory. "Benign" here means "nobody has reported it",
#    not "proven safe", which is why the source says "assumed".
# 3. Unknown: everything else, mostly recent versions.
import csv
import json
import os

import pandas as pd
import requests

from synthetic import generate as synthetic

# Downloaded data is saved here so we don't download it twice.
CACHE_DIR = "cache"
HAND_LABELS_FILE = os.path.join("collectors", "hand_labels.csv")
OSV_URL = "https://api.osv.dev/v1/query"

# A version must be at least this old to be assumed benign.
BENIGN_MIN_AGE_DAYS = 90
# A package must have at least this many downloads a week to count as
# popular enough that a bad version would have been noticed.
POPULAR_MIN_WEEKLY_DOWNLOADS = 100_000

BENIGN_SOURCE = "assumed_benign_aged"


# Return {version: (label, label_source)} for one package.
def load_hand_labels(name):
    labels = {}
    with open(HAND_LABELS_FILE, newline="") as f:
        for line in csv.DictReader(f):
            if line["package"] == name:
                labels[line["version"]] = (line["label"], line["label_source"])
    return labels


# Versions of a package that the hand list marks as malicious.
def hand_malicious_versions(name):
    return [
        version
        for version, (label, _source) in load_hand_labels(name).items()
        if label == "malicious"
    ]


# Return every OSV advisory for an npm package (cached).
def load_advisories(name):
    path = os.path.join(CACHE_DIR, f"osv_{name}.json")
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        pass

    advisories = []
    query = {"package": {"name": name, "ecosystem": "npm"}}
    while True:
        resp = requests.post(OSV_URL, json=query, timeout=30)
        resp.raise_for_status()
        page = resp.json()
        advisories.extend(page.get("vulns", []))
        # OSV returns long results in pages.
        if not page.get("next_page_token"):
            break
        query["page_token"] = page["next_page_token"]

    os.makedirs(CACHE_DIR, exist_ok=True)
    with open(path, "w") as f:
        json.dump(advisories, f)
    return advisories


# Return {version: advisory_id} for versions OSV records as malware.
#
# Malware advisories have ids starting with "MAL-". Ordinary
# vulnerabilities (GHSA, CVE) are ignored: a vulnerable version is not a
# malicious one.
def osv_malware_versions(name):
    malware = {}
    for advisory in load_advisories(name):
        if not advisory.get("id", "").startswith("MAL-"):
            continue
        for affected in advisory.get("affected", []):
            if affected.get("package", {}).get("name") != name:
                continue
            for version in affected.get("versions", []):
                malware[version] = advisory["id"]
    return malware


# Return last week's npm download count for a package (cached).
def weekly_downloads(name):
    path = os.path.join(CACHE_DIR, f"downloads_{name}.json")
    try:
        with open(path) as f:
            return json.load(f)["downloads"]
    except FileNotFoundError:
        pass

    resp = requests.get(
        f"https://api.npmjs.org/downloads/point/last-week/{name}", timeout=30
    )
    resp.raise_for_status()
    data = resp.json()
    os.makedirs(CACHE_DIR, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f)
    return data["downloads"]


# Fill label and label_source on every row of one package.
def label_versions(name, rows):
    # Synthetic packages come with their own exact labels.
    if synthetic.is_synthetic(name):
        known = synthetic.get_labels(name)
        for row in rows:
            row["label"], row["label_source"] = known[row["version"]]
        return

    hand = load_hand_labels(name)

    # If a lookup fails, nothing is assumed benign for this package.
    try:
        malware = osv_malware_versions(name)
        popular = weekly_downloads(name) >= POPULAR_MIN_WEEKLY_DOWNLOADS
    except (requests.RequestException, KeyError) as err:
        print(f"Label lookups failed for {name}, leaving versions unknown: {err}")
        malware = {}
        popular = False

    cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(days=BENIGN_MIN_AGE_DAYS)

    for row in rows:
        version = row["version"]
        row["label"] = "unknown"
        row["label_source"] = None

        # Tier 1: the hand list always wins.
        if version in hand:
            row["label"], row["label_source"] = hand[version]
            continue

        # OSV calls it malware but nobody has checked it by hand yet.
        if version in malware:
            print(f"{name}@{version} has malware advisory {malware[version]} "
                  f"but is not in {HAND_LABELS_FILE}")
            continue

        # Tier 2: old enough, popular, and no advisory against it.
        old_enough = bool(row["published"]) and pd.Timestamp(row["published"]) < cutoff
        if popular and old_enough:
            row["label"] = "benign"
            row["label_source"] = BENIGN_SOURCE
        # Tier 3: everything else stays unknown.
