import hashlib
import pickle
import subprocess
import requests


def find_user(cursor, user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")


def run_command(user_arg):
    subprocess.run(f"ls {user_arg}", shell=True, check=False)


def decode_session(payload):
    return pickle.loads(payload)


def fetch_remote(user_url):
    return requests.get(user_url, timeout=5)


def weak_digest(data):
    return hashlib.md5(data).hexdigest()
