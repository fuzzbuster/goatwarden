CREATE TABLE audit_secret_refs (
    ref TEXT NOT NULL,
    event_id TEXT NOT NULL REFERENCES audit_events(id) ON DELETE CASCADE,
    PRIMARY KEY (ref, event_id)
) WITHOUT ROWID;
CREATE INDEX audit_secret_refs_event_idx ON audit_secret_refs(event_id);

INSERT INTO audit_secret_refs (ref, event_id)
SELECT DISTINCT j.value, a.id
FROM audit_events AS a, json_each(CASE WHEN json_valid(a.secret_refs) THEN a.secret_refs END) AS j
WHERE j.type = 'text';

CREATE TRIGGER audit_secret_refs_insert AFTER INSERT ON audit_events BEGIN
    INSERT INTO audit_secret_refs (ref, event_id)
    SELECT DISTINCT j.value, NEW.id
    FROM json_each(CASE WHEN json_valid(NEW.secret_refs) THEN NEW.secret_refs END) AS j
    WHERE j.type = 'text';
END;

CREATE TRIGGER audit_secret_refs_update AFTER UPDATE OF secret_refs ON audit_events BEGIN
    DELETE FROM audit_secret_refs WHERE event_id = OLD.id;
    INSERT INTO audit_secret_refs (ref, event_id)
    SELECT DISTINCT j.value, NEW.id
    FROM json_each(CASE WHEN json_valid(NEW.secret_refs) THEN NEW.secret_refs END) AS j
    WHERE j.type = 'text';
END;
