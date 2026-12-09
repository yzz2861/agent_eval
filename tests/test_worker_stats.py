from gunicorn.workers.workerstats import WorkerStats


def test_worker_stats_snapshot_and_transitions():
    stats = WorkerStats()

    stats.set_pid(1234)
    stats.increment("queued", 2)
    stats.increment("active")
    stats.increment("pending")
    stats.increment("keepalive")
    stats.increment("connections", 4)
    stats.increment("requests", 3)
    stats.set_accepting(False)

    snapshot = stats.snapshot()
    assert snapshot == {
        "pid": 1234,
        "queued": 2,
        "active": 1,
        "pending": 1,
        "keepalive": 1,
        "connections": 4,
        "requests": 3,
        "accepting": False,
        "draining": True,
    }

    stats.decrement("queued")
    assert stats.snapshot()["queued"] == 1
    stats.close()
