-- =============================================================================
-- schema.sql - Gobbledygook (bazka pisana w PostgreSQL 15)
-- Plik zaweira pełny schemat bazy danych.
--
-- Import:        psql "$DATABASE_URL" -f schema.sql
-- Dokumentacja:  docs/database/README.md
-- =============================================================================

BEGIN;

-- ---------------------------------------------------------------------------
-- Tożsamość klientów. 
-- Serwer nie zna nazw użytkowników: uid = base64(hash(username)).
-- ---------------------------------------------------------------------------
CREATE TABLE users (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    uid        text        NOT NULL UNIQUE,
    public_key text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE  users             IS 'Tożsamości klientów';
COMMENT ON COLUMN users.uid         IS 'base64(hash(username)) - identyfikator używany w API';
COMMENT ON COLUMN users.public_key  IS 'Klucz publiczny klienta do szyfrowania kluczy wiadomości';

-- ---------------------------------------------------------------------------
-- Jednorazowe wyzwania challenge-response do rejestracji i logowania.
-- Bez FK do users, bo rejestracja zapisuje wyzwanie zanim konto zostanie utworzone.
-- ---------------------------------------------------------------------------
CREATE TABLE auth_challenges (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    uid              text        NOT NULL,
    purpose          text        NOT NULL,
    client_challenge text        NOT NULL,
    server_challenge text        NOT NULL,
    public_key       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    consumed_at      timestamptz,

    CONSTRAINT auth_challenges_purpose_chk CHECK (purpose IN ('register', 'login')),
    CONSTRAINT auth_challenges_expiry_chk  CHECK (expires_at > created_at)
);

COMMENT ON TABLE  auth_challenges               IS 'Jednorazowe wyzwania challenge-response (rejestracja i logowanie)';
COMMENT ON COLUMN auth_challenges.uid           IS 'Bez FK, bo rejestracja wyprzedza utworzenie konta';
COMMENT ON COLUMN auth_challenges.purpose       IS 'register | login';
COMMENT ON COLUMN auth_challenges.consumed_at   IS 'NULL = nieużyte (po ustawieniu wyzwanie jest martwe (replay protection))';
COMMENT ON COLUMN auth_challenges.public_key    IS 'public key do rejestracji bo trzeba go gdzieś przechować przed dodaniem użytkownika do tabeli users';

CREATE INDEX auth_challenges_uid_purpose_idx ON auth_challenges (uid, purpose);
CREATE INDEX auth_challenges_expires_idx    ON auth_challenges (expires_at);

-- ---------------------------------------------------------------------------
-- Sesje. 
-- W bazie jesthash tokenu, nie sam token.
-- ---------------------------------------------------------------------------
CREATE TABLE sessions (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    uid        text        NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
    token_hash text        NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,

    CONSTRAINT sessions_expiry_chk CHECK (expires_at > created_at)
);

COMMENT ON TABLE  sessions            IS 'Aktywne sesje (w bazie leży hash tokenu, nie sam token)';
COMMENT ON COLUMN sessions.token_hash IS 'Hash tokenu sesyjnego';
COMMENT ON COLUMN sessions.revoked_at IS 'NULL = aktywna; ustawione = wylogowana/unieważniona';

CREATE INDEX sessions_uid_idx     ON sessions (uid);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- ---------------------------------------------------------------------------
-- Czaty grupowe. 
-- ---------------------------------------------------------------------------
CREATE TABLE groupchats (
    id         text        PRIMARY KEY,
    leader_uid text        NOT NULL REFERENCES users(uid) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE  groupchats             IS 'Czaty grupowe';
COMMENT ON COLUMN groupchats.leader_uid  IS 'Twórca/lider czatu';

CREATE TABLE groupchat_members (
    groupchat_id text        NOT NULL REFERENCES groupchats(id) ON DELETE CASCADE,
    user_uid     text        NOT NULL REFERENCES users(uid)     ON DELETE CASCADE,
    joined_at    timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (groupchat_id, user_uid)
);

COMMENT ON TABLE  groupchat_members           IS 'Członkostwo w czatach (relacja N:M)';
COMMENT ON COLUMN groupchat_members.joined_at IS 'Moment dołączenia';

CREATE INDEX groupchat_members_user_uid_idx ON groupchat_members (user_uid);

-- ---------------------------------------------------------------------------
-- Klucze szyfrujące wiadomości w czacie + ich dystrybucja.
-- Każdy odbiorca dostaje własną kopię klucza, zaszyfrowaną jego kluczem publicznym.
-- ---------------------------------------------------------------------------
CREATE TABLE message_keys (
    id           text        PRIMARY KEY,
    groupchat_id text        NOT NULL REFERENCES groupchats(id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE message_keys IS 'Klucze szyfrujące wiadomości w czacie';

CREATE INDEX message_keys_groupchat_idx ON message_keys (groupchat_id);

CREATE TABLE message_key_recipients (
    message_key_id text NOT NULL REFERENCES message_keys(id) ON DELETE CASCADE,
    user_uid       text NOT NULL REFERENCES users(uid)       ON DELETE CASCADE,
    encrypted_key  text NOT NULL,

    PRIMARY KEY (message_key_id, user_uid)
);

COMMENT ON TABLE  message_key_recipients               IS 'Zaszyfrowane kopie klucza - osobna dla każdego członka';
COMMENT ON COLUMN message_key_recipients.encrypted_key IS 'Klucz message_keys zaszyfrowany kluczem publicznym user_uid';

CREATE INDEX message_key_recipients_user_idx ON message_key_recipients (user_uid);

-- ---------------------------------------------------------------------------
-- Wiadomości zaszyfrowane.
-- Kolejność wyświetlania ustala klient po tampie TSA z szyfrogramu (serwer go nie widzi).
-- ---------------------------------------------------------------------------
CREATE TABLE messages (
    id                bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    groupchat_id      text        NOT NULL REFERENCES groupchats(id)    ON DELETE CASCADE,
    sender_uid        text        REFERENCES users(uid)                 ON DELETE SET NULL,
    encrypted_message text        NOT NULL,
    message_key_id    text        NOT NULL REFERENCES message_keys(id) ON DELETE RESTRICT,
    received_at       timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE  messages                   IS 'Zaszyfrowane wiadomości';
COMMENT ON COLUMN messages.id                IS 'Techniczny kursor pobierania';
COMMENT ON COLUMN messages.sender_uid        IS 'Metadane nadawcy( NULL = zatarte/nieznane)';
COMMENT ON COLUMN messages.encrypted_message IS 'Szyfrogram obiektu message';
COMMENT ON COLUMN messages.message_key_id    IS 'Klucz użyty do zaszyfrowania. RESTRICT chroni historię przed skasowaniem klucza';

CREATE INDEX messages_groupchat_id_idx ON messages (groupchat_id, id);

COMMIT;
