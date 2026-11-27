import requests
import pandas as pd

from collectors.github_api import get_user


# Look up each npm publisher from the npm dataframe on GitHub.
#
# Returns one row per publisher with their GitHub info and how many
# packages they maintain.
def collect_publishers(df):
    # dropna() skips packages with no publisher, unique() removes repeats.
    publishers = df["publisher"].dropna().unique()

    rows = []
    for name in publishers:
        try:
            profile = get_user(name)
        except requests.RequestException as err:
            rows.append({"publisher": name, "error": str(err)})
            continue

        if profile is None:
            # The npm name does not match any GitHub user.
            rows.append({"publisher": name, "found_on_github": False})
            continue

        rows.append({
            "publisher":       name,
            "found_on_github": True,
            "github_url":      profile["html_url"],
            "real_name":       profile.get("name"),
            "company":         profile.get("company"),
            "location":        profile.get("location"),
            "public_repos":    profile["public_repos"],
            "followers":       profile["followers"],
            "github_created":  profile["created_at"],
        })

    github_df = pd.DataFrame(rows)

    # How many packages each publisher maintains, from the day_1 data.
    packages_per_publisher = (
        df.groupby("publisher")["package"]
        .nunique()
        .rename("n_packages")
        .reset_index()
    )
    return github_df.merge(packages_per_publisher, on="publisher", how="left")
