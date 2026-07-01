"""
Intentionally vulnerable code, for exercising semgrep/bandit detection only.
Do not use any of these patterns in real code.
"""

import os
import subprocess
import hashlib

DB_PASSWORD = "SuperSecret123!"  # hardcoded credential


def run_user_command(user_input):
    # command injection
    os.system("echo " + user_input)


def run_shell(cmd):
    # shell=True with untrusted input
    subprocess.call(cmd, shell=True)


def weak_hash(data):
    # weak hashing algorithm
    return hashlib.md5(data.encode()).hexdigest()


def evaluate(expr):
    # arbitrary code execution
    return eval(expr)


def build_query(table, user_id):
    # SQL injection via string formatting
    query = "SELECT * FROM %s WHERE id = '%s'" % (table, user_id)
    return query
