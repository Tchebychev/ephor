import urllib.request
import requests


def fetch_unsafe(user_url):
    # ruleid: sast.py.ssrf-requests
    return requests.get(user_url, timeout=5)


def urlopen_unsafe(target_url):
    # ruleid: sast.py.ssrf-requests
    return urllib.request.urlopen(target_url)


def fetch_safe():
    # ok: sast.py.ssrf-requests
    return requests.get("https://api.example.com/health", timeout=5)


def urlopen_safe():
    # ok: sast.py.ssrf-requests
    return urllib.request.urlopen("https://api.example.com/status")
