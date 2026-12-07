-- M3 slice 5: collector certificate renewal by proof of possession.
--
-- A renewal issues a successor certificate linked to the certificate that
-- requested it. The successor's chain is kept (certificates are public) so a
-- retry with the same key receives the same certificate. The predecessor is
-- marked superseded and stays usable for a bounded overlap, ending early when
-- the successor is first used.
ALTER TABLE collector_certificate
    ADD COLUMN predecessor_serial text,
    ADD COLUMN chain              text[],
    ADD COLUMN superseded_at      timestamptz;

-- At most one successor per certificate, even under concurrent renewals.
CREATE UNIQUE INDEX collector_certificate_successor
    ON collector_certificate (issuer_id, predecessor_serial) WHERE predecessor_serial IS NOT NULL;
