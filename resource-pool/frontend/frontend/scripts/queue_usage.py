"""Usage periods for reservations that actually entered the active state."""
import json
import time


HISTORY_SECONDS = 3 * 86400


def initialize(db, now):
    db.execute('''CREATE TABLE IF NOT EXISTS queue_usage_history (
        job TEXT NOT NULL, account TEXT NOT NULL, started REAL NOT NULL, finished REAL NOT NULL,
        allocations TEXT NOT NULL DEFAULT '{}', purpose TEXT NOT NULL DEFAULT '',
        PRIMARY KEY(job, started))''')
    db.execute('CREATE INDEX IF NOT EXISTS queue_usage_history_finished ON queue_usage_history(finished)')
    columns = {row['name'] for row in db.execute('PRAGMA table_info(queue_usage_history)')}
    if 'allocations' not in columns:
        db.execute("ALTER TABLE queue_usage_history ADD COLUMN allocations TEXT NOT NULL DEFAULT '{}'")
    if 'purpose' not in columns:
        db.execute("ALTER TABLE queue_usage_history ADD COLUMN purpose TEXT NOT NULL DEFAULT ''")
    for event, condition in (
        ('DELETE', ''),
        ('UPDATE OF state, activated', "AND (NEW.state<>'active' OR NEW.activated IS NOT OLD.activated)"),
    ):
        trigger = 'queue_usage_end_on_' + event.split()[0].lower()
        db.execute(f'DROP TRIGGER IF EXISTS {trigger}')
        db.execute(f'''CREATE TRIGGER {trigger} AFTER {event} ON unified_tasks
            WHEN OLD.state='active' AND OLD.activated>0 {condition}
            BEGIN
                INSERT OR IGNORE INTO queue_usage_history(job, account, started, finished, allocations, purpose)
                VALUES (OLD.id, OLD.account, OLD.activated,
                        MAX(OLD.activated, (julianday('now')-2440587.5)*86400.0),
                        COALESCE((SELECT old_allocations FROM unified_night_reclaims
                            WHERE job=OLD.id AND at>=OLD.activated ORDER BY at, id LIMIT 1), OLD.allocations),
                        OLD.purpose);
            END''')

    cutoff = now - HISTORY_SECONDS
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_queue_events'").fetchone():
        db.execute('''INSERT OR IGNORE INTO queue_usage_history(job, account, started, finished)
            SELECT job, account, activated, occurred FROM agent_queue_events
            WHERE state='ended' AND activated>0 AND occurred>=? AND occurred>=activated''', (cutoff,))
        # The earlier event stream did not record active-to-queued transitions.
        # An administrator preemption notice identifies the end of those periods.
        db.execute('''INSERT OR IGNORE INTO queue_usage_history(job, account, started, finished)
            SELECT notice.job, event.account, event.activated, notice.at
            FROM unified_notice_events notice
            JOIN agent_queue_events event ON event.seq = (
                SELECT seq FROM agent_queue_events
                WHERE job=notice.job AND state='active' AND activated>0 AND activated<=notice.at
                ORDER BY activated DESC, seq DESC LIMIT 1)
            WHERE notice.kind='preempted' AND notice.at>=?
              AND json_extract(notice.payload, '$.previous_state')='active' ''', (cutoff,))

        # Prefer the start event so partial card reclaims don't erase original card assignments.
        db.execute('''UPDATE queue_usage_history AS history
            SET allocations=COALESCE((SELECT e.allocations FROM agent_queue_events e
                WHERE e.job=history.job AND e.account=history.account AND e.activated=history.started
                  AND e.state IN ('active','ended') AND e.allocations NOT IN ('','{}')
                ORDER BY CASE e.state WHEN 'active' THEN 0 ELSE 1 END, e.seq LIMIT 1), '{}')
            WHERE history.finished>=? AND history.allocations='{}' ''', (cutoff,))

    db.execute('''UPDATE queue_usage_history AS history
        SET purpose=COALESCE((SELECT purpose FROM unified_tasks
            WHERE id=history.job AND account=history.account), '')
        WHERE history.finished>=? AND history.purpose='' ''', (cutoff,))

def recent(store):
    now = time.time()
    with store.db() as db:
        rows = db.execute('''SELECT a.employee, a.name, h.started, h.finished, h.allocations, h.purpose
            FROM queue_usage_history h JOIN accounts a ON a.id=h.account
            WHERE h.finished>=?
            UNION ALL
            SELECT a.employee, a.name, task.activated AS started, NULL AS finished, task.allocations, task.purpose
            FROM unified_tasks task JOIN accounts a ON a.id=task.account
            WHERE task.state='active' AND task.activated>0
            ORDER BY started DESC''', (now-HISTORY_SECONDS,)).fetchall()

    records = []
    for row in rows:
        end = row['finished'] if row['finished'] is not None else now
        records.append(dict(row, allocations=json.loads(row['allocations']),
                            used_seconds=max(0, end-row['started'])))
    return records
