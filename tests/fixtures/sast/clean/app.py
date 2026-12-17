import hashlib
import subprocess
import requests
import yaml


def find_user_safe(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))


def run_command_safe(user_arg):
    subprocess.run(["ls", user_arg], shell=False, check=True)


def decode_config_safe(raw_yaml):
    return yaml.safe_load(raw_yaml)


def fetch_health_safe():
    return requests.get("https://api.example.com/health", timeout=5)


def strong_digest(data):
    return hashlib.sha256(data).hexdigest()
