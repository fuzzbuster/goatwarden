ALTER TABLE access_requests ADD COLUMN approval_source TEXT NOT NULL DEFAULT ''
    CHECK (approval_source IN ('', 'human', 'policy', 'lease_reuse'));

-- Older Brokers used synthetic approver IDs. Prefer actual decisions over an
-- ID comparison: a configured human may have the same ID as the policy actor.
UPDATE access_requests
SET approval_source = CASE
    WHEN matched_grant_id IS NOT NULL AND matched_grant_id <> '' THEN 'lease_reuse'
    WHEN EXISTS (
        SELECT 1 FROM audit_events
        WHERE request_id = access_requests.id AND event_type = 'request.approved'
    ) THEN 'human'
    WHEN approver_id = 'system:policy' OR EXISTS (
        SELECT 1 FROM audit_events
        WHERE request_id = access_requests.id AND event_type = 'request.auto_approved'
    ) THEN 'policy'
    WHEN approver_id IS NOT NULL AND approver_id <> '' THEN 'human'
    ELSE ''
END
WHERE status IN ('approved', 'consumed');
