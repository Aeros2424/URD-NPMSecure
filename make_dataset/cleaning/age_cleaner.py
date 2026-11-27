import pandas as pd

# Versions older than this are flagged as stale.
STALE_YEARS = 4
# Versions older than this are removed from the data.
FILTER_YEARS = 5


# Return a cleaned copy of the npm dataframe.
#
# Versions published more than FILTER_YEARS ago are dropped, and the
# remaining ones older than STALE_YEARS get stale = True.
# The dataframe passed in is not changed.
def clean_by_age(df):
    df = df.copy()

    # Age of each version, measured from today.
    df["published"] = pd.to_datetime(df["published"], utc=True)
    now = pd.Timestamp.now(tz="UTC")

    # Versions with no publish date are kept.
    too_old = df["published"] < now - pd.DateOffset(years=FILTER_YEARS)
    df = df[~too_old].reset_index(drop=True)

    df["stale"] = df["published"] < now - pd.DateOffset(years=STALE_YEARS)
    return df
