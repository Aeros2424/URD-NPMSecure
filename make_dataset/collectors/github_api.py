import keyring
import requests

# The GitHub REST API root. Every request below is built from this.
BASE_URL = "https://api.github.com"


# Build the headers sent with every GitHub request.
#
# A token is added when one is saved, because GitHub allows far more
# requests per hour to a signed-in caller than to an anonymous one.
def _headers():
    # Always ask for the JSON format of the API.
    headers = {"Accept": "application/vnd.github+json"}

    # Optional: a personal access token raises the rate limit from
    # 60 requests/hour (anonymous) to 5000 requests/hour.
    # It is read from Windows Credential Manager (saved in step 2).
    token = keyring.get_password("URD_proposal", "GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


# Return the public profile of a GitHub user as a dict.
#
# Returns None if no GitHub user has that name (HTTP 404).
def get_user(username):
    resp = requests.get(
        f"{BASE_URL}/users/{username}",
        headers=_headers(),
        timeout=10,
    )
    if resp.status_code == 404:
        return None
    # Any other error (rate limit, server problem) raises an exception.
    resp.raise_for_status()
    return resp.json()


if __name__ == "__main__":
    # Quick connection test: run this file directly.
    profile = get_user("expressjs")
    if profile:
        print("Connected to GitHub.")
        print(profile["login"], "-", profile["public_repos"], "public repos")
    else:
        print("User not found.")
