import hashlib
import json
import os
import subprocess
import urllib.request

import requests
import yaml


def find_user_parameterized(cursor, user_id):
    cursor.execute("SELECT id, email FROM users WHERE id = %s", (user_id,))


def list_directory_safe(user_arg):
    subprocess.run(["ls", "-la", user_arg], shell=False, check=True)


def check_uptime_static():
    os.system("uptime")


def parse_yaml_safe(raw_yaml):
    return yaml.safe_load(raw_yaml)


def parse_yaml_safe_loader(raw_yaml):
    return yaml.load(raw_yaml, Loader=yaml.SafeLoader)


def parse_json_payload(raw_payload):
    return json.loads(raw_payload)


def fetch_health_static():
    return requests.get("https://api.example.com/health", timeout=5)


def fetch_status_urlopen_static():
    return urllib.request.urlopen("https://api.example.com/status")


def strong_sha256_digest(data):
    return hashlib.sha256(data).hexdigest()


def non_security_cache_key(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
