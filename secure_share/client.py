# client.py
# The program each person runs (the owner and the team members)
# The first word after client.py is who you are
#
#   python client.py alice keygen
#   python client.py alice register
#   python client.py alice create-team blue
#   python client.py alice invite bob
#   python client.py bob join blue
#   python client.py alice send
#   python client.py bob fetch
#   python client.py bob fetch outputs\decrypted_dataset.csv     (also saves it as a csv)
#
# Add --yes to invite or join to skip the fingerprint question

import csv
import json
import os
import sys

import requests

import crypto
import protect

# Each person's files (their keys) are kept in their own folder outside of the project
# I did this so the keys cant end up getting uploaded with the code
HOME = os.environ.get("SECURE_SHARE_HOME", os.path.join(os.path.expanduser("~"), ".secure_share"))

DEFAULT_SERVER = "http://127.0.0.1:8000"
DEFAULT_SERVER_KEY = os.path.join("server_files", "server_public.pem")
DEFAULT_DATASET = os.path.join("..", "make_dataset", "outputs", "synthetic", "npm_versions_clean.csv")


# Small helper functions

# Where one of a person's files is
def path(name, filename):
    return os.path.join(HOME, name, filename)


# Reads one of a person's files (stops if it is not there yet)
def read(name, filename):
    if not os.path.exists(path(name, filename)):
        sys.exit(f"{name} has no {filename} yet. Run keygen and register first.")
    with open(path(name, filename)) as f:
        return f.read()


# Saves one of a person's files
def write(name, filename, text):
    os.makedirs(os.path.join(HOME, name), exist_ok=True)
    with open(path(name, filename), "w") as f:
        f.write(text)


# Sends a message to the server and gets the answer back
# If the server refused it, the program stops and shows why
def post(url, body):
    try:
        reply = requests.post(url, json=body, timeout=30).json()
    except requests.RequestException:
        sys.exit("Could not reach the server. Is it running?")
    if "error" in reply:
        sys.exit("Refused by the server: " + reply["error"])
    return reply


# Asks a yes or no question (skipped if --yes was typed)
def confirm(question):
    if "--yes" in sys.argv:
        return
    if input(question + " [y/n] ").strip().lower() != "y":
        sys.exit("Stopped.")


# Step 1: making the keys
# First, the client (owner or team member) generates RSA keys (public and private) for signatures
# It also makes a diffie-hellman private key here, since it is needed later when the owner invites them (the second diffie-hellman exchange)

def keygen(name):
    if os.path.exists(path(name, "rsa_private.pem")):
        sys.exit(f"{name} already has keys.")
    rsa_private = crypto.rsa_generate()
    write(name, "rsa_private.pem", crypto.private_key_to_text(rsa_private))
    write(name, "dh_private.txt", str(crypto.dh_private_key()))
    print(f"Keys created for {name}.")
    print("Fingerprint:", crypto.fingerprint(rsa_private.public_key()))


# Loads a person's RSA private key from their folder
def load_rsa(name):
    return crypto.private_key_from_text(read(name, "rsa_private.pem"))


# Step 2: registration
# Registration is basically so the server learns the client's public key and confirms the client really owns it
# The client creates a signature over its own public key with its own private key, then sends over the public key with the signature
# Same thing is done for its diffie-hellman public key
# The client is also given the server's public key and checks the server's signatures against it
# This is necessary so all communication between the two is verified and can be traced back to a person (non-repudiation)

def register(name, server_url=DEFAULT_SERVER, server_key_file=DEFAULT_SERVER_KEY):
    rsa_private = load_rsa(name)
    rsa_public_text = crypto.public_key_to_text(rsa_private.public_key())
    dh_public_text = str(crypto.dh_public_key(int(read(name, "dh_private.txt"))))

    post(server_url + "/register", {
        "name": name,
        "rsa_public_key": rsa_public_text,
        "dh_public_key": dh_public_text,
        "rsa_signature": crypto.rsa_sign(rsa_private, rsa_public_text.encode()),
        "dh_signature": crypto.rsa_sign(rsa_private, dh_public_text.encode()),
    })

    # Save the server's public key, since this is the only server the client will trust from now on
    with open(server_key_file) as f:
        server_public_text = f.read()
    write(name, "server_public.pem", server_public_text)
    write(name, "server_url.txt", server_url)
    print(f"{name} is registered.")
    print("Server fingerprint:", crypto.fingerprint(crypto.public_key_from_text(server_public_text)))


# Step 3: first diffie-hellman exchange (client and server)
# First diffie-hellman exchange is between the server and the client, and both use the computed shared key as a session key
# Each side signs its diffie-hellman public key, so a third party cant swap in its own
# This happens at the start of every command below

def connect(name):
    rsa_private = load_rsa(name)
    server_public = crypto.public_key_from_text(read(name, "server_public.pem"))
    url = read(name, "server_url.txt")

    # The client makes its diffie-hellman keys for this session, signs the public key with its RSA private key, and sends the public key with the signature
    dh_private = crypto.dh_private_key()
    dh_public_text = str(crypto.dh_public_key(dh_private))
    reply = post(url + "/hello", {
        "name": name,
        "dh_public_key": dh_public_text,
        "signature": crypto.rsa_sign(rsa_private, dh_public_text.encode()),
    })

    # Same thing in reverse: the client verifies the server's signature with the server's public key it saved, and stops if it fails
    # This is what stops a man-in-the-middle, since they cant make the server's signature
    signed = (dh_public_text + reply["dh_public_key"]).encode()
    if not crypto.rsa_verify(server_public, signed, reply["signature"]):
        sys.exit("Stopped: the server's signature does not verify. This is not the trusted server.")

    # Now both sides compute the shared key, and thats the session key
    session_key = crypto.dh_shared_key(int(reply["dh_public_key"]), dh_private)
    return {"name": name, "url": url, "id": reply["session_id"], "key": session_key,
            "rsa_private": rsa_private, "server_public": server_public}


# Step 4: sending a message
# The session key encrypts every message in both directions with aes-gcm, so the message cant be read while its in transit
# The client also signs every message (a new signature each time) so the server can verify who sent it

def message(session, action, **fields):
    request = json.dumps({"action": action, **fields}).encode()
    encrypted = crypto.aes_encrypt(session["key"], request)
    signature = crypto.rsa_sign(session["rsa_private"], encrypted.encode())
    reply = post(session["url"] + "/message", {
        "session_id": session["id"], "encrypted": encrypted, "signature": signature,
    })
    # The reply is decrypted with the same session key
    # If it got changed on the way, aes-gcm fails and the client stops
    try:
        return json.loads(crypto.aes_decrypt(session["key"], reply["encrypted"]))
    except ValueError:
        sys.exit("Stopped: the server's reply was changed on the way.")


# Step 5: team keys and the second diffie-hellman exchange

# Loads the team name and the two team keys from a person's folder
def load_team(name):
    team = json.loads(read(name, "team.json"))
    return team["team"], crypto.to_bytes(team["hmac_key"]), crypto.to_bytes(team["column_key"])


# Saves the team name and the two team keys into a person's folder
def save_team(name, team, hmac_key, column_key):
    write(name, "team.json", json.dumps({
        "team": team, "hmac_key": crypto.to_text(hmac_key), "column_key": crypto.to_text(column_key),
    }))


# The owner creates the team and the two team keys
# One is for the aes-gcm encrypted columns, and the other is for hmac (the pseudonyms for package name and publisher)
# The keys are made on the owner's side since the server should never get them
def create_team(name, team):
    session = connect(name)
    message(session, "create_team", team=team)
    save_team(name, team, crypto.new_key(), crypto.new_key())
    print(f"Team {team} created. Two team keys made: one for HMAC pseudonyms, one for encrypting columns.")


# Second diffie-hellman exchange, with the server acting as an intermediary
# The owner and team member send their public keys to each other, and the computed shared key is used to encrypt the two team keys (created by the owner) with aes-gcm
# That is what gets sent to the team member
def invite(name, user):
    team, hmac_key, column_key = load_team(name)
    session = connect(name)

    # The owner gets the team member's public keys from the server, and compares the fingerprint with the one the team member sees on their end
    # This is needed since otherwise the server could hand over the wrong person's key
    info = message(session, "get_user", user=user)
    their_rsa = crypto.public_key_from_text(info["rsa_public_key"])
    print(f"{user}'s fingerprint:", crypto.fingerprint(their_rsa))
    confirm(f"Is that the fingerprint {user} sees on their own screen?")

    # The owner verifies the team member's signature on their diffie-hellman public key
    # The owner checks this themselves since the server is only carrying it
    if not crypto.rsa_verify(their_rsa, info["dh_public_key"].encode(), info["dh_signature"]):
        sys.exit(f"Stopped: {user}'s Diffie-Hellman public key is not signed by {user}.")

    # Then the owner makes their own diffie-hellman keys and computes the shared key, which only the owner and the team member can compute
    my_dh_private = crypto.dh_private_key()
    my_dh_public_text = str(crypto.dh_public_key(my_dh_private))
    shared_key = crypto.dh_shared_key(int(info["dh_public_key"]), my_dh_private)

    # The two team keys get encrypted with the shared key (aes-gcm), signed by the owner, and left on the server for the team member to pick up
    sealed_keys = crypto.aes_encrypt(shared_key, hmac_key + column_key)
    signature = crypto.rsa_sign(session["rsa_private"], (my_dh_public_text + sealed_keys).encode())
    message(session, "invite", team=team, user=user,
            owner_dh_public_key=my_dh_public_text, sealed_keys=sealed_keys, signature=signature)
    print(f"{user} invited to {team}. The team keys were encrypted so only {user} can open them.")


# The team member gets the two team keys and decrypts them with the computed shared key that only them and the owner have
def join(name, team):
    session = connect(name)
    invitation = message(session, "join", team=team)

    owner_rsa = crypto.public_key_from_text(invitation["owner_rsa_public_key"])
    print(f"Invited by {invitation['owner']}, fingerprint:", crypto.fingerprint(owner_rsa))
    confirm("Is that the owner's fingerprint?")

    # First, the team member verifies the owner's signature with the owner's public key
    signed = (invitation["owner_dh_public_key"] + invitation["sealed_keys"]).encode()
    if not crypto.rsa_verify(owner_rsa, signed, invitation["signature"]):
        sys.exit("Stopped: the invitation is not signed by the owner.")

    # Then the team member computes the same shared key (the owner's diffie-hellman public key + their own private key), and decrypts the team keys with it
    my_dh_private = int(read(name, "dh_private.txt"))
    shared_key = crypto.dh_shared_key(int(invitation["owner_dh_public_key"]), my_dh_private)
    try:
        keys = crypto.aes_decrypt(shared_key, invitation["sealed_keys"])
    except ValueError:
        sys.exit("Stopped: the team keys could not be decrypted.")
    save_team(name, team, keys[:32], keys[32:])
    print(f"{name} joined {team} and now holds the two team keys.")


# Step 6 and 7: protecting the dataset and sending it

# Checks the server's signature on a verdict with the server's public key
# This is so the client knows the verdict really came from the server and wasnt changed
def verdict_is_genuine(session, row_id, verdict, signature):
    text = (row_id + "|" + verdict).encode()
    return crypto.rsa_verify(session["server_public"], text, signature)


# Finally, the team keys are used to encrypt the confidential columns of the dataset, and HMAC the two main identifiers (publisher and package name) into pseudonyms
# This is all done before anything is sent, and then it goes to the server
def send(name, dataset=DEFAULT_DATASET):
    team, hmac_key, column_key = load_team(name)
    with open(dataset, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    protected = [protect.protect_row(row, hmac_key, column_key) for row in rows]

    session = connect(name)
    reply = message(session, "send", team=team, rows=protected)

    # The server sends back a verdict for each row (suspicious or not flagged), signed with its own private key
    # Each signature gets verified here
    # I also count the verdicts next to my own labels (the labels werent sent), just to see how the server did
    counts = {}
    for row, item in zip(rows, reply["verdicts"]):
        if not verdict_is_genuine(session, item["row_id"], item["verdict"], item["signature"]):
            sys.exit("Stopped: a verdict's signature does not verify.")
        key = (row.get("label", "?"), item["verdict"])
        counts[key] = counts.get(key, 0) + 1

    print(f"Sent {len(rows)} rows to team {team}. Every verdict's signature verified.")
    for (label, verdict), count in sorted(counts.items()):
        print(f"  my label: {label:<10} server verdict: {verdict:<12} rows: {count}")


# Step 8: getting the dataset

# The team member fetches the rows and verdicts from the server (the server checks the team member's signature and that they belong to the team before sending it)
# Then the team member decrypts the encrypted columns using the team keys
def fetch(name, output=None):
    team, hmac_key, column_key = load_team(name)
    session = connect(name)
    reply = message(session, "fetch", team=team)

    print(f"{len(reply['rows'])} rows in team {team}:")
    print(f"  {'package':<24} {'version':<10} {'verdict':<12} sent by")
    decrypted = []
    for item in reply["rows"]:
        row_id = item["row"]["row_id"]
        if not verdict_is_genuine(session, row_id, item["verdict"], item["signature"]):
            sys.exit("Stopped: a verdict's signature does not verify.")
        row = protect.unprotect_row(item["row"], column_key)
        print(f"  {row['package']:<24} {row['version']:<10} {item['verdict']:<12} {item['sender']}")
        row["verdict"] = item["verdict"]
        row["sent_by"] = item["sender"]
        decrypted.append(row)

    # If a file name was given, the decrypted rows also get saved as a csv file
    # I add the server's verdict and who sent the row at the end, since those dont come from the dataset itself
    if output and decrypted:
        with open(output, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(decrypted[0]))
            writer.writeheader()
            writer.writerows(decrypted)
        print(f"Saved the decrypted rows to {output}")


# The commands

# Reads what was typed (the name, the command, and anything after it) and runs the matching function above
def main():
    args = [a for a in sys.argv[1:] if a != "--yes"]
    if len(args) < 2:
        sys.exit("usage: python client.py NAME keygen | register | create-team TEAM | "
                 "invite USER | join TEAM | send | fetch [FILE.csv]")
    name, command, extra = args[0], args[1], args[2:]

    if command == "keygen":
        keygen(name)
    elif command == "register":
        register(name, *extra)
    elif command == "create-team" and extra:
        create_team(name, extra[0])
    elif command == "invite" and extra:
        invite(name, extra[0])
    elif command == "join" and extra:
        join(name, extra[0])
    elif command == "send":
        send(name, *extra)
    elif command == "fetch":
        fetch(name, *extra)
    else:
        sys.exit("unknown command, or a name is missing after it")


if __name__ == "__main__":
    main()
