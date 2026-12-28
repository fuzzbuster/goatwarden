ALTER TABLE access_requests ADD COLUMN redeemed_at DATETIME;
ALTER TABLE access_requests ADD COLUMN report_wait_ns INTEGER NOT NULL DEFAULT 3600000000000;
ALTER TABLE access_requests ADD COLUMN report_exit_code INTEGER;
ALTER TABLE access_requests ADD COLUMN report_duration_ms INTEGER;

-- Old approvals could be completed without redemption. Recover these facts
-- independently from the immutable events, retaining the first recorded report.
UPDATE access_requests AS r
SET redeemed_at = (
    SELECT created_at FROM audit_events
    WHERE request_id = r.id AND event_type = 'grant.redeemed'
    ORDER BY rowid LIMIT 1
)
WHERE status = 'consumed';

UPDATE access_requests AS r
SET (completed_at, report_exit_code, report_duration_ms) = (
    SELECT created_at, exit_code, duration_ms FROM audit_events
    WHERE request_id = r.id AND event_type = 'command.completed'
    ORDER BY rowid LIMIT 1
)
WHERE EXISTS (
    SELECT 1 FROM audit_events WHERE request_id = r.id AND event_type = 'command.completed'
);
