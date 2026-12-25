-- Revoke retired sessions. A fresh login must prove a supported role.
DELETE FROM operator_session WHERE role = 'analyst';
ALTER TABLE operator_session DROP CONSTRAINT operator_session_role_check,
    ADD CONSTRAINT operator_session_role_check CHECK (role IN ('viewer', 'operator', 'administrator'));
