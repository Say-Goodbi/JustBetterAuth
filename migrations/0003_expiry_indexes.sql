-- Indexes for cleanup(): without them, deleting expired rows scans the whole table.

CREATE INDEX jba_session_expires_idx ON jba_session (expires_at);
CREATE INDEX jba_session_absolute_expires_idx ON jba_session (absolute_expires_at);
CREATE INDEX jba_verification_expires_idx ON jba_verification (expires_at);
-- Only used links: the index stays small while the table holds mostly live ones.
CREATE INDEX jba_verification_consumed_idx ON jba_verification (consumed_at)
  WHERE consumed_at IS NOT NULL;
