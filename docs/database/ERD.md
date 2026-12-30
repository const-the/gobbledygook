# Model danych - ERD

## Diagram (Mermaid)

```mermaid
erDiagram
    users ||--o{ sessions : "ma sesje"
    users ||--o{ auth_challenges : "ma wyzwania"
    users ||--o{ groupchat_members : "nalezy do"
    groupchats ||--o{ groupchat_members : "ma czlonkow"
    groupchats ||--o{ message_keys : "ma klucze"
    message_keys ||--o{ message_key_recipients : "rozdanie klucza"
    users ||--o{ message_key_recipients : "dostaje kopie"
    message_keys ||--o{ messages : "szyfruje"
    groupchats ||--o{ messages : "zawiera"
    users ||--o{ messages : "wysyla"

    users {
        uuid id PK
        text uid UK "base64 hash usernamea"
        text public_key
        timestamptz created_at
    }
    auth_challenges {
        uuid id PK
        text uid "bez FK"
        text purpose "register | login"
        text client_challenge
        text server_challenge
        text public_key "tylko do rejestracji"
        timestamptz expires_at
        timestamptz consumed_at "NULL = nieuzyte"
    }
    sessions {
        uuid id PK
        text uid FK
        text token_hash UK "hash, nie token"
        timestamptz expires_at
        timestamptz revoked_at "NULL = aktywna"
    }
    groupchats {
        text id PK "groupchat_id z API"
        text leader_uid FK
    }
    groupchat_members {
        text groupchat_id PK_FK
        text user_uid PK_FK
        timestamptz joined_at
    }
    message_keys {
        text id PK
        text groupchat_id FK
    }
    message_key_recipients {
        text message_key_id PK_FK
        text user_uid PK_FK
        text encrypted_key "dla tego odbiorcy"
    }
    messages {
        bigint id PK "kursor pobierania"
        text groupchat_id FK
        text sender_uid FK "NULL = zatarty"
        text encrypted_message "AEAD + token TSA (kolejnosc po TSA)"
        text message_key_id FK
        timestamptz received_at
    }
```

## Mapa na endpointy API

| Endpoint | Tabele |
|---|---|
| `POST /auth/register/begin` | `auth_challenges` (INSERT) |
| `POST /auth/register/confirm` | `auth_challenges` (UPDATE `consumed_at`), `users` (INSERT) |
| `POST /auth/init` | `auth_challenges` (INSERT) |
| `POST /auth/login` | `auth_challenges` (UPDATE), `sessions` (INSERT) |
| `POST /auth/logout` | `sessions` (UPDATE `revoked_at`) |
| `GET /user/{uid}` | `users` |
| `GET /user/{uid}/gcs` | `groupchats` ⋈ `groupchat_members` |
| `POST /gc/new` | `groupchats`, `groupchat_members`, `message_keys`, `message_key_recipients` *(jedna transakcja)* |
| `GET /gc/{id}` | `groupchats` ⋈ `groupchat_members`, `message_keys` ⋈ `message_key_recipients` |
| `POST /msg/send/{gc_id}` | `messages` (INSERT) |
| `GET /gc/{id}/message?last_seen_id=` | `messages` (`WHERE id > last_seen_id ORDER BY id` - kursor pobierania; kolejność wyświetlania ustala klient po timestampie TSA) |


