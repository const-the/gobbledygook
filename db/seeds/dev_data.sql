-- =============================================================================
-- dev_data.sql - dane testowe
--
-- Skrypt jest idempotentny (takie smiszne słowo): można go odpalać wielokrotnie bez błędów
-- i duplikowania danych (stałe klucze są i "ON CONFLICT DO NOTHING").
--
-- Wartości zaszyfrowane to losowe base64 - do testów API i interfejsu.
-- =============================================================================

BEGIN;

-- Dwóch testowych użytkowników (uid = 44-znakowe base64, jak w specu API)
INSERT INTO users (uid, public_key) VALUES
    ('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
     'dm9TL1BBaTRaSk1NRUFLcFJSd0pXTXlZWHpwMWQvQUVmS1ZMYUNNMWpZWERHK29hQloyYkVhTVgwUEVscm5LZHhjWVp0cFJ2a2pDKytqZHRvMkhUeGNKUGhHVFlOTG5JTm5IUnB1WllEbVZBZlp2bGxkZFdnWVZ4VklEYkxoT3VZQ1lkc212QVRIOFBNaFN0UkdWODlSdkZ5amVrMGpSdHh2U0hmVGVhS2lnMHlkYW1DYXNBV1pDe2tzVktVU29zdUlONVdURVZFTVpIbWVoOEpkb2ZaU3Nzc3lBSjExUVlrZ2t2U1NQdW1BQVE5Zjg='),
    ('BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
     'Zm9laXdjaGZ1ZWl3aGNyZnF1ZWliamNodWVxdWVpd2loY2Z1ZWl3aGNyZnF1ZWliamNodWVxdWVpd2loY2Z1ZWl3aGNyZnF1ZWliamNodWVxdWVpd2loY2Z1ZWl3aGNyZnF1ZWliamNodWVxdWVpd2loY2Z1ZWl3aGNyZnF1ZWliamNodWVxdWVpd2loY2Z1ZWk=')
ON CONFLICT (uid) DO NOTHING;

-- Testowy czat (leader = pierwszy użytkownik)
INSERT INTO groupchats (id, leader_uid) VALUES
    ('demo-gc', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
ON CONFLICT (id) DO NOTHING;

INSERT INTO groupchat_members (groupchat_id, user_uid) VALUES
    ('demo-gc', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='),
    ('demo-gc', 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=')
ON CONFLICT (groupchat_id, user_uid) DO NOTHING;

-- Jeden klucz wiadomości, rozdany obu uczestnikom (osobna zaszyfrowana kopia)
INSERT INTO message_keys (id, groupchat_id) VALUES
    ('demo-key-1', 'demo-gc')
ON CONFLICT (id) DO NOTHING;

INSERT INTO message_key_recipients (message_key_id, user_uid, encrypted_key) VALUES
    ('demo-key-1', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', 'emFzenlmcm93YW5lLXBhdGEtZGEtYS1kby11em5pZWN6bmlrYQ=='),
    ('demo-key-1', 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=', 'emFzenlmcm93YW5lLXBhdGEtZGEtYi1kby11em5pZWN6bmlrYQ==')
ON CONFLICT (message_key_id, user_uid) DO NOTHING;

-- Dwie wiadomości-testy (treść zaszyfrowana po stronie klienta).
INSERT INTO messages (groupchat_id, sender_uid, encrypted_message, message_key_id)
SELECT 'demo-gc', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
       'QUVBRF9URVNUX1pBU1pZRlJPVkFOWVkx', 'demo-key-1'
WHERE NOT EXISTS (
    SELECT 1 FROM messages
     WHERE groupchat_id = 'demo-gc'
       AND encrypted_message = 'QUVBRF9URVNUX1pBU1pZRlJPVkFOWVkx');

INSERT INTO messages (groupchat_id, sender_uid, encrypted_message, message_key_id)
SELECT 'demo-gc', 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
       'QUVBRF9URVNUX1pBU1pZRlJPVkFOWVkxMg==', 'demo-key-1'
WHERE NOT EXISTS (
    SELECT 1 FROM messages
     WHERE groupchat_id = 'demo-gc'
       AND encrypted_message = 'QUVBRF9URVNUX1pBU1pZRlJPVkFOWVkxMg==');

COMMIT;
