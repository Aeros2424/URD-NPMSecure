# protect.py
# This is where the dataset gets protected. It happens on the client, before anything is sent to the server (lecture 8)
# It also decrypts the encrypted columns again for a team member that has the team keys

import crypto

# What happens to each column

# These columns get removed completely and are never sent, since it is personal info that isnt needed (full name, company and location of the publisher)
# The label is removed too, since thats the answer and the server shouldnt get it
REMOVE = ["real_name", "company", "location", "github_created", "label", "label_source"]

# The two main identifiers (package name and publisher) get turned into pseudonyms with hmac
PSEUDONYM = ["package", "publisher"]

# These columns get encrypted with aes-gcm using the team column key
# Basically anything that identifies the package or a person, which team mates need to read but the server doesnt
ENCRYPT = ["package", "publisher", "tarball", "shasum", "integrity", "git_head",
           "repository", "maintainers", "github_url", "install_script_text", "deps_added"]

# These go from an exact number to a range (like 100-999), since the exact number could point to one person
RANGE = ["followers", "public_repos", "n_packages"]

# These just become True/False (was there a value or not), since the server only needs to know if it exists
BOOLEAN = ["attestations", "npm_signature"]

# Every other column (version, published, the True/False flags...) is left readable, since the server needs those to score the row


# Changes an exact number into a range, so 420 becomes "100-999" and 7 becomes "1-9"
# If theres no number it becomes "unknown"
def to_range(value):
    try:
        number = int(float(value))
    except ValueError:
        return "unknown"
    if number <= 0:
        return "0"
    low = 10 ** (len(str(number)) - 1)
    return f"{low}-{low * 10 - 1}"


# Takes one row of the dataset and gives back the protected row
# This is where the two team keys are used: the hmac key for the pseudonyms, and the column key for the aes-gcm encrypted columns
def protect_row(row, hmac_key, column_key):
    protected = {}

    # The row id is an hmac of the package + version, so each row has its own id without showing which package it is
    protected["row_id"] = crypto.pseudonym(hmac_key, row["package"] + "@" + row["version"])

    for column, value in row.items():
        if column in REMOVE:
            continue
        # Package name and publisher get both: a pseudonym (cant be reversed) and an encrypted copy
        # I did both since the pseudonym alone means a team member could never read the real name
        if column in PSEUDONYM:
            protected[column + "_pseudonym"] = crypto.pseudonym(hmac_key, value)
        if column in ENCRYPT:
            protected[column + "_encrypted"] = crypto.aes_encrypt(column_key, value.encode("utf-8"))
        elif column in RANGE:
            protected[column + "_range"] = to_range(value)
        elif column in BOOLEAN:
            protected["has_" + column] = str(value != "")
        else:
            protected[column] = value
    return protected


# The team member decrypts the encrypted columns with the team column key
# The pseudonyms are left alone since those cant be decrypted
def unprotect_row(protected, column_key):
    row = {}
    for column, value in protected.items():
        if column.endswith("_encrypted"):
            name = column[: -len("_encrypted")]
            row[name] = crypto.aes_decrypt(column_key, value).decode("utf-8")
        else:
            row[column] = value
    return row
