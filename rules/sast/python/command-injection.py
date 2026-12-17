import os
import subprocess


def run_shell_unsafe(user_arg):
    # ruleid: sast.py.command-injection
    subprocess.run(f"ls {user_arg}", shell=True, check=False)


def run_os_system_unsafe(user_arg):
    # ruleid: sast.py.command-injection
    os.system("echo " + user_arg)


def run_safe_list(user_arg):
    # ok: sast.py.command-injection
    subprocess.run(["ls", user_arg], shell=False, check=True)


def run_safe_static():
    # ok: sast.py.command-injection
    os.system("uptime")
