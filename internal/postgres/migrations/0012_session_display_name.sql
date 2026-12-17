-- What to call the signed-in person on screen, from the sign-in token's
-- profile claims (name, email or preferred_username). Empty when the token
-- carried none fit to show; the console then shows the subject. It never
-- decides access.
ALTER TABLE operator_session
    ADD COLUMN display_name text NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 128);
