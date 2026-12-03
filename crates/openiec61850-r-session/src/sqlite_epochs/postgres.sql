-- Install once as a dedicated trusted schema owner in the authority database.
BEGIN;
CREATE SCHEMA nonce_authority;
REVOKE ALL ON SCHEMA nonce_authority FROM PUBLIC;
CREATE TABLE nonce_authority.counters (
    namespace uuid PRIMARY KEY,
    last_value numeric NOT NULL CHECK (last_value = trunc(last_value)
        AND last_value BETWEEN 0 AND 18446744073709551615)
);
CREATE TABLE nonce_authority.bindings (
    principal regrole PRIMARY KEY,
    namespace uuid NOT NULL REFERENCES nonce_authority.counters,
    writable boolean NOT NULL
);
CREATE FUNCTION nonce_authority.watermark() RETURNS numeric
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE value numeric;
BEGIN
    SELECT c.last_value INTO STRICT value FROM nonce_authority.counters c
    JOIN nonce_authority.bindings b USING (namespace)
    WHERE b.principal = session_user::regrole;
    RETURN value;
END $$;
CREATE FUNCTION nonce_authority.advance(candidate numeric) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE target uuid;
BEGIN
    SELECT namespace INTO STRICT target FROM nonce_authority.bindings
    WHERE principal = session_user::regrole AND writable;
    IF candidate IS NULL OR candidate <> trunc(candidate) OR candidate NOT BETWEEN 1 AND 18446744073709551615 THEN
        RAISE EXCEPTION 'Invalid counter value';
    END IF;
    IF current_setting('synchronous_commit') <> 'remote_apply' THEN
        PERFORM set_config('synchronous_commit', 'on', true);
    END IF;
    UPDATE nonce_authority.counters SET last_value = candidate
    WHERE namespace = target AND last_value < candidate;
    RETURN FOUND;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA nonce_authority FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA nonce_authority FROM PUBLIC;
COMMIT;
