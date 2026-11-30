"""Rotation job.

Added module docstring and logging, shifting line numbers.
"""
import logging
import pickle
import subprocess

log = logging.getLogger(__name__)

TEMPLATE = "rotate --db main"


def rotate(blob):
    log.info("rotating")
    exec("cmd = '%s'" % TEMPLATE)
    data = pickle.loads(blob)
    return subprocess.call("ls -l /tmp", shell=True)

