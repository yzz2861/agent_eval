#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Two-process upload demo for the filetype authorization handoff entry.

A receiver process deposits upload prefixes; a classifier process
promotes them through tentative -> verified -> sealed. The first
classifier is killed mid-pipeline to show that a replacement
classifier recomputes every ticket from the persisted fragments.
A plain, unconfirmable fragment never leaves quarantined reading.

Run from the repository root:

    python examples/handoff_demo.py
"""

from __future__ import absolute_import, print_function

import multiprocessing as mp
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from filetype.handoff import (  # noqa
    HandoffEntry, QUARANTINED_READ, INSPECT_METADATA, READ_CONTENT,
    RELEASE_ARCHIVE,
)

FIXTURE = os.path.join(os.path.dirname(__file__), '..',
                       'tests', 'fixtures', 'sample.png')

PLAIN_FRAGMENT = b'meeting notes: remember to water the plants'


def say(role, message):
    print('[%s] %s' % (role, message), flush=True)


def read_fixture(limit=None):
    with open(FIXTURE, 'rb') as fp:
        return fp.read(limit) if limit else fp.read()


def receiver_process(handoff_dir):
    """Upload receiver: only prefixes are available at this stage."""
    entry = HandoffEntry(handoff_dir)

    legit = entry.receive(read_fixture(261), upload_id='upload-legit')
    say('receiver', 'legit prefix -> state=%s ext=%s (%s)'
        % (legit.state, legit.extension, legit.reason))

    plain = entry.receive(PLAIN_FRAGMENT, upload_id='upload-plain')
    say('receiver', 'plain fragment -> state=%s (%s)'
        % (plain.state, plain.reason))


def classifier_process_round1(handoff_dir):
    """First classifier: verifies, then dies before sealing."""
    entry = HandoffEntry(handoff_dir)
    ticket = entry.load_ticket('upload-legit')
    ticket = entry.verify(ticket, read_fixture())
    say('classifier#1', 'continuous content re-confirmed -> state=%s'
        % ticket.state)
    say('classifier#1', 'crashing before seal (process lost)')
    sys.stdout.flush()
    os._exit(1)  # simulate abrupt classifier process loss


def classifier_process_round2(handoff_dir):
    """Replacement classifier: recomputes, seals, enforces rules."""
    entry = HandoffEntry(handoff_dir)

    tickets = {t.upload_id: t for t in entry.recover()}
    for upload_id, ticket in sorted(tickets.items()):
        say('classifier#2', 'recomputed %s -> state=%s'
            % (upload_id, ticket.state))

    legit = entry.seal(tickets['upload-legit'], read_fixture())
    say('classifier#2', 'sealed archive -> state=%s' % legit.state)
    say('classifier#2', 'sealed releases: metadata=%s content=%s '
        'archive=%s' % (
            entry.authorize(legit, INSPECT_METADATA),
            entry.authorize(legit, READ_CONTENT),
            entry.authorize(legit, RELEASE_ARCHIVE)))
    content = entry.release_content(legit)
    say('classifier#2', 'released %d sealed bytes' % len(content))

    plain = tickets['upload-plain']
    say('classifier#2', 'plain fragment releases: metadata=%s '
        'content=%s archive=%s quarantined_read=%s' % (
            entry.authorize(plain, INSPECT_METADATA),
            entry.authorize(plain, READ_CONTENT),
            entry.authorize(plain, RELEASE_ARCHIVE),
            entry.authorize(plain, QUARANTINED_READ)))
    reader = entry.open_quarantined_reader(plain)
    say('classifier#2', 'quarantined read only: %r' % reader.read())


def run(handoff_dir, target):
    methods = mp.get_all_start_methods()
    ctx = mp.get_context('fork' if 'fork' in methods else 'spawn')
    proc = ctx.Process(target=target, args=(handoff_dir,))
    proc.start()
    proc.join()
    return proc.exitcode


def main():
    handoff_dir = tempfile.mkdtemp(prefix='filetype-handoff-')
    try:
        run(handoff_dir, receiver_process)

        exitcode = run(handoff_dir, classifier_process_round1)
        say('main', 'classifier#1 exited with code %s (lost)' % exitcode)

        run(handoff_dir, classifier_process_round2)
    finally:
        shutil.rmtree(handoff_dir, True)


if __name__ == '__main__':
    main()
