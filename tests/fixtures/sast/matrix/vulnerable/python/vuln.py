import hashlib
import os
import pickle
import subprocess
import urllib.request

import requests
import yaml


def find_user_fstring(cursor, user_id):
    cursor.execute(f"SELECT id, email FROM users WHERE id = {user_id}")


def find_user_percent(cursor, user_email):
    cursor.execute("SELECT id, email FROM users WHERE email = '%s'" % user_email)


def find_user_format(cursor, order_code):
    cursor.execute("SELECT id, total FROM orders WHERE code = '{}'".format(order_code))


def run_shell_command(user_arg):
    subprocess.run(f"ls -la {user_arg}", shell=True, check=False)


def run_os_system_command(user_arg):
    os.system("echo " + user_arg)


def decode_pickle_session(raw_payload):
    return pickle.loads(raw_payload)


def parse_untrusted_yaml(raw_yaml):
    return yaml.load(raw_yaml)


def parse_unsafe_loader_yaml(raw_yaml):
    return yaml.load(raw_yaml, Loader=yaml.UnsafeLoader)


def fetch_remote_resource(target_url):
    return requests.get(target_url, timeout=5)


def fetch_urlopen_resource(target_url):
    return urllib.request.urlopen(target_url)


def legacy_md5_digest(data):
    return hashlib.md5(data).hexdigest()


def legacy_sha1_digest(data):
    return hashlib.sha1(data).hexdigest()
