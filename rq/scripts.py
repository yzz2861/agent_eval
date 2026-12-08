import calendar
import json
import logging
from typing import Literal

from .defaults import RQ_KEY_PREFIX
from .exceptions import DuplicateJobError
from .logutils import blue, green

logger = logging.getLogger('rq.scripts')

# Lua script for atomic unique enqueue: check existence, save job, push to queue
UNIQUE_ENQUEUE_SCRIPT = """
    -- KEYS[1] = job key (rq:job:{job_id})
    -- KEYS[2] = queue key (rq:queue:{queue_name})
    -- ARGV[1] = job_id
    -- ARGV[2] = push direction ("L", "R", or "N" for no push)
    -- ARGV[3] = TTL in seconds (-1 for no TTL)
    -- ARGV[4+] = field1, value1, field2, value2, ... for HSET

    -- Check if job hash already exists
    if redis.call("EXISTS", KEYS[1]) == 1 then
        return 0  -- Duplicate, reject
    end

    -- Save job hash
    if #ARGV > 3 then
        redis.call("HSET", KEYS[1], unpack(ARGV, 4))
    end

    -- Set TTL if specified
    local ttl = tonumber(ARGV[3])
    if ttl and ttl > 0 then
        redis.call("EXPIRE", KEYS[1], ttl)
    end

    -- Push job ID to queue (skip if "N")
    if ARGV[2] == "L" then
        redis.call("LPUSH", KEYS[2], ARGV[1])
    elseif ARGV[2] == "R" then
        redis.call("RPUSH", KEYS[2], ARGV[1])
    end

    return 1  -- Success
"""


def get_unique_enqueue_script(connection):
    """Return the registered Lua script for unique enqueue."""
    return connection.register_script(UNIQUE_ENQUEUE_SCRIPT)


def save_unique_job(connection, queue_key, job, enqueue=True, at_front=False):
    """Atomically check uniqueness, save job, and optionally push to queue using Lua script.

    Args:
        connection: Redis connection
        queue_key (str): The Redis key for the queue
        job (Job): The job to enqueue
        enqueue (bool): Whether to push job ID to the queue. Defaults to True.
            Set to False for sync jobs that don't need to be queued.
        at_front (bool): Whether to push to front of queue

    Returns:
        bool: True if job was enqueued, False if duplicate exists

    Raises:
        DuplicateJobError: If a job with the same ID already exists
    """
    script = get_unique_enqueue_script(connection)

    hset_args = _build_hset_args(job)

    # Determine TTL (-1 means no TTL)
    ttl = job.ttl if job.ttl is not None else -1

    # Determine push direction: "L" for front, "R" for back, "N" for no push
    if not enqueue:
        push_direction = 'N'
    elif at_front:
        push_direction = 'L'
    else:
        push_direction = 'R'

    # Execute the Lua script
    result = script(
        keys=[job.key, queue_key],
        args=[job.id, push_direction, ttl] + hset_args,
    )

    if result == 0:
        raise DuplicateJobError(f"Job with ID '{job.id}' already exists")

    logger.debug('Uniquely enqueued job %s into %s', blue(job.id), green(queue_key))
    return True


# Lua script for atomic unique schedule: check existence, save job, add to scheduled registry
UNIQUE_SCHEDULE_SCRIPT = """
    -- KEYS[1] = job key (rq:job:{job_id})
    -- KEYS[2] = scheduled registry key (rq:scheduled:{queue_name})
    -- KEYS[3] = queues key (rq:queues)
    -- ARGV[1] = job_id
    -- ARGV[2] = TTL in seconds (-1 for no TTL)
    -- ARGV[3] = scheduled timestamp (UTC)
    -- ARGV[4] = queue key (rq:queue:{queue_name})
    -- ARGV[5+] = field1, value1, field2, value2, ... for HSET

    -- Check if job hash already exists
    if redis.call("EXISTS", KEYS[1]) == 1 then
        return 0  -- Duplicate, reject
    end

    -- Save job hash
    if #ARGV > 4 then
        redis.call("HSET", KEYS[1], unpack(ARGV, 5))
    end

    -- Set TTL if specified
    local ttl = tonumber(ARGV[2])
    if ttl and ttl > 0 then
        redis.call("EXPIRE", KEYS[1], ttl)
    end

    -- Add to scheduled registry sorted set
    redis.call("ZADD", KEYS[2], tonumber(ARGV[3]), ARGV[1])

    -- Register queue
    redis.call("SADD", KEYS[3], ARGV[4])

    return 1  -- Success
"""


def _build_hset_args(job):
    """Build flat list of field/value pairs from job.to_dict() for use in Lua HSET calls."""
    job_data = job.to_dict()
    hset_args = []
    for key, value in job_data.items():
        if value is not None:
            hset_args.append(key)
            if isinstance(value, bytes):
                hset_args.append(value)
            else:
                hset_args.append(str(value) if not isinstance(value, str) else value)
    return hset_args


# Atomically resolve the deferred members of a batch.  This is the only write
# that happens after the batch receipt's job hashes and dependency links are
# durably committed.  For every member still in DEFERRED, read its dependency
# statuses from the same job hashes, then promote it exactly once.
PROMOTE_BATCH_JOBS_SCRIPT = """
    -- KEYS[1] = queue list key
    -- KEYS[2] = deferred registry key
    -- KEYS[3] = batch receipt key
    -- ARGV[1] = job key prefix (rq:job:)
    -- ARGV[2] = enqueued_at timestamp
    -- ARGV[3] = resolved_at timestamp
    -- ARGV[4] = JSON list of jobs submitted without dependencies
    -- ARGV[5] = JSON list of jobs submitted with dependencies

    local queue_key = KEYS[1]
    local deferred_key = KEYS[2]
    local batch_key = KEYS[3]
    local job_prefix = ARGV[1]
    local enqueued_at = ARGV[2]
    local resolved_at = ARGV[3]
    local ordinary_ids = cjson.decode(ARGV[4])
    local dependent_ids = cjson.decode(ARGV[5])
    local promoted = {}

    local unmet = {}
    for _, job_id in ipairs(dependent_ids) do
        local job_key = job_prefix .. job_id
        local status = redis.call('HGET', job_key, 'status')
        if status == 'deferred' then
            local deps_json = redis.call('HGET', job_key, 'dependency_ids')
            local deps = {}
            if deps_json then
                deps = cjson.decode(deps_json)
            end
            local allow_failures = tonumber(redis.call('HGET', job_key, 'allow_dependency_failures') or '0')
            local met = true
            for _, dep_id in ipairs(deps) do
                local dep_status = redis.call('HGET', job_prefix .. dep_id, 'status')
                if dep_status == false then
                    -- A dependency whose job hash was deleted is considered met.
                elseif dep_status == 'finished' then
                    -- Met.
                elseif allow_failures == 1 and dep_status == 'failed' then
                    -- Met because the dependent allows failures.
                else
                    met = false
                    break
                end
            end

            if met then
                redis.call('HSET', job_key, 'status', 'queued', 'enqueued_at', enqueued_at)
                redis.call('ZREM', deferred_key, job_id)
                local at_front = redis.call('HGET', job_key, 'enqueue_at_front')
                if at_front and at_front ~= '0' then
                    redis.call('LPUSH', queue_key, job_id)
                else
                    redis.call('RPUSH', queue_key, job_id)
                end
                for _, dep_id in ipairs(deps) do
                    redis.call('SREM', job_prefix .. dep_id .. ':dependents', job_id)
                end
                promoted[#promoted + 1] = job_id
            else
                unmet[#unmet + 1] = job_id
            end
        elseif status then
            -- Another worker (or a previous recovery pass) already moved this member.
            promoted[#promoted + 1] = job_id
        end
    end

    local result = {}
    for _, job_id in ipairs(ordinary_ids) do
        result[#result + 1] = job_id
    end
    for _, job_id in ipairs(unmet) do
        result[#result + 1] = job_id
    end
    for _, job_id in ipairs(promoted) do
        result[#result + 1] = job_id
    end

    redis.call(
        'HSET',
        batch_key,
        'status', 'resolved',
        'resolved_at', resolved_at,
        'result_job_ids', cjson.encode(result),
        'promoted_job_ids', cjson.encode(promoted)
    )
    return promoted
"""


def promote_batch_jobs(
    connection,
    queue_key: str,
    deferred_key: str,
    batch_key: str,
    job_prefix: str,
    enqueued_at: str,
    resolved_at: str,
    job_ids,
    ordinary_job_ids=None,
    dependent_job_ids=None,
):
    """Run the batch promotion script on a connection or pipeline."""
    if ordinary_job_ids is None or dependent_job_ids is None:
        all_ids = list(job_ids)
        ordinary_job_ids = all_ids
        dependent_job_ids = []
    keys = [queue_key, deferred_key, batch_key]
    args = [
        job_prefix,
        enqueued_at,
        resolved_at,
        json.dumps(list(ordinary_job_ids)),
        json.dumps(list(dependent_job_ids)),
    ]
    return connection.eval(PROMOTE_BATCH_JOBS_SCRIPT, len(keys), *keys, *args)


def get_unique_schedule_script(connection):
    """Return the registered Lua script for unique schedule."""
    return connection.register_script(UNIQUE_SCHEDULE_SCRIPT)


def schedule_unique_job(connection, queue_key, registry_key, job, scheduled_datetime):
    """Atomically check uniqueness, save job, and add to scheduled registry using Lua script.

    Args:
        connection: Redis connection
        queue_key (str): The Redis key for the queue (e.g. rq:queue:default)
        registry_key (str): The Redis key for the scheduled registry (e.g. rq:scheduled:default)
        job (Job): The job to schedule
        scheduled_datetime (datetime): The scheduled execution time

    Returns:
        bool: True if job was scheduled successfully

    Raises:
        DuplicateJobError: If a job with the same ID already exists
    """
    script = get_unique_schedule_script(connection)

    hset_args = _build_hset_args(job)

    # Determine TTL (-1 means no TTL)
    ttl = job.ttl if job.ttl is not None else -1

    # Convert datetime to UTC timestamp (same logic as ScheduledJobRegistry.schedule)
    if not scheduled_datetime.tzinfo:
        scheduled_datetime = scheduled_datetime.astimezone()
    timestamp = calendar.timegm(scheduled_datetime.utctimetuple())

    queues_key = RQ_KEY_PREFIX + ':queues'

    result = script(
        keys=[job.key, registry_key, queues_key],
        args=[job.id, ttl, timestamp, queue_key] + hset_args,
    )

    if result == 0:
        raise DuplicateJobError(f"Job with ID '{job.id}' already exists")

    logger.debug('Uniquely scheduled job %s in %s', blue(job.id), green(registry_key))
    return True


# Lua script for atomic lock acquire-or-refresh.
ACQUIRE_OR_REFRESH_LOCK_SCRIPT = """
    -- KEYS[1] = lock key
    -- ARGV[1] = owner token
    -- ARGV[2] = TTL in seconds
    -- returns 1 = acquired, 2 = refreshed, 0 = taken by another owner
    local value = redis.call('GET', KEYS[1])
    if not value then
        redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
        return 1
    elseif value == ARGV[1] then
        redis.call('EXPIRE', KEYS[1], ARGV[2])
        return 2
    end
    return 0
"""


def acquire_or_refresh_lock(
    connection, lock_key: str, owner_token: str, ttl: int
) -> Literal['acquired', 'refreshed', 'taken']:
    """Atomically acquire a lock or refresh its TTL if already held by `owner_token`.

    Args:
        connection: Redis connection
        lock_key (str): The Redis key for the lock
        owner_token (str): Token identifying the lock owner
        ttl (int): Lock TTL in seconds

    Returns:
        str: `acquired` if the lock was empty and is now owned, `refreshed` if it
            already held `owner_token` and its TTL was extended, `taken` if it is
            held by another owner (left untouched).
    """
    script = connection.register_script(ACQUIRE_OR_REFRESH_LOCK_SCRIPT)
    result = script(keys=[lock_key], args=[owner_token, ttl])
    if result == 1:
        return 'acquired'
    elif result == 2:
        return 'refreshed'
    return 'taken'


# Lua script for atomic token-checked lock release. A plain GET + DEL sequence is racy:
# the lock can change owners between the two commands, deleting another owner's lock.
RELEASE_LOCK_SCRIPT = """
    -- KEYS[1] = lock key
    -- ARGV[1] = owner token
    -- returns 1 = deleted, 0 = not owned (absent or taken by another owner, left untouched)
    if redis.call('GET', KEYS[1]) == ARGV[1] then
        return redis.call('DEL', KEYS[1])
    end
    return 0
"""


def release_lock(connection, lock_key: str, owner_token: str) -> bool:
    """Atomically delete a lock if it is still held by `owner_token`.

    Args:
        connection: Redis connection
        lock_key (str): The Redis key for the lock
        owner_token (str): Token identifying the lock owner

    Returns:
        bool: True if the lock was deleted, False if it was absent or held by
            another owner (left untouched).
    """
    script = connection.register_script(RELEASE_LOCK_SCRIPT)
    return bool(script(keys=[lock_key], args=[owner_token]))
