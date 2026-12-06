# scrt-cabinet

Платформа на Spring Boot. Поки що в ній один модуль, `identity-service`: єдиний акаунт для кількох проєктів (SSO), OAuth2/OIDC Authorization Server, користувачі, ролі й права.

**Стек:** Java 21, Spring Boot 4.1, Spring Security + Spring Authorization Server, PostgreSQL 17, Liquibase, Maven.

## Запуск

1. У корені створи `.env`:
   ```
   POSTGRES_PASSWORD=пароль
   ```
   Необов'язково: `POSTGRES_DB` (за замовчуванням `scrt_identity`), `POSTGRES_USER` (`scrt`).
2. Запусти `IdentityServiceApplication` (або `./mvnw -pl identity-service spring-boot:run`). Docker Compose підніметься автоматично, Liquibase застосує міграції.

| Сервіс | Адреса |
|---|---|
| identity-service | http://localhost:8080 |
| PostgreSQL | localhost:5432 |
| Adminer | http://localhost:8081 (сервер `postgres-identity`) |

## Конфігурація

| Змінна | За замовчуванням | Призначення |
|---|---|---|
| `BFF_CLIENT_SECRET` | `dev-secret-change-me` | секрет клієнта `scrt-bff` (використовується при першій реєстрації клієнта в БД) |
| `BFF_REDIRECT_URI` | `http://localhost:8082/login/oauth2/code/scrt` | redirect URI клієнта `scrt-bff` |
| `ISSUER_URI` | `http://localhost:8080` | значення `iss` у токенах |
| `scrt.jwt.key-file` | `./.keys/jwk.json` | файл RSA-ключа підпису JWT (створюється при першому запуску, у `.gitignore`) |

## Ендпоінти

Усі інші шляхи закриті (`403`).

### Публічні

| Метод | Шлях | Опис |
|---|---|---|
| GET | `/actuator/health` | стан сервісу, також `/actuator/health/**` (liveness, readiness) |
| POST | `/api/auth/register` | реєстрація користувача |
| GET, POST | `/login` | форма логіну (CSRF-захист увімкнено) |

#### `POST /api/auth/register`

Тіло (`application/json`):

| Поле | Обов'язкове | Обмеження |
|---|---|---|
| `email` | так | коректний email, до 255 символів; зберігається в нижньому регістрі, унікальний |
| `password` | так | 8–72 символи |
| `displayName` | ні | до 120 символів |

Відповіді:

| Код | Коли |
|---|---|
| `201` | `{ "id": "<uuid>", "email": "...", "displayName": "..." }` |
| `400` | не пройшла валідація |
| `409` | email уже зареєстровано |

Новий користувач отримує роль `USER` застосунку `scrt-bff`. Пароль зберігається як `{bcrypt}...`.

### Захищені (Bearer-токен)

| Метод | Шлях | Опис |
|---|---|---|
| GET | `/api/me` | профіль поточного користувача |

#### `GET /api/me`

Заголовок: `Authorization: Bearer <access_token>`.

| Код | Коли |
|---|---|
| `200` | `{ "id": "<uuid>", "email": "...", "displayName": "...", "authorities": ["ROLE_USER", "profile:read", ...] }` |
| `401` | немає токена або він недійсний |
| `404` | користувача з `uid` з токена не існує |

### OAuth2 / OIDC

| Метод | Шлях | Опис |
|---|---|---|
| GET | `/oauth2/authorize` | початок Authorization Code flow, неавтентифікованого користувача перенаправляє на `/login` |
| POST | `/oauth2/token` | обмін `code` або `refresh_token` на токени; автентифікація клієнта `client_secret_basic` |
| GET | `/oauth2/jwks` | публічні ключі для перевірки підпису JWT |
| GET | `/.well-known/openid-configuration` | OIDC discovery |
| GET | `/.well-known/oauth-authorization-server` | метадані сервера авторизації |

Інші стандартні ендпоінти Spring Authorization Server (`/oauth2/revoke`, `/oauth2/introspect`, `/userinfo`, `/connect/logout`) доступні, але проєктом поки не використовуються.

## Автентифікація

Клієнт: `scrt-bff`.

| Параметр | Значення |
|---|---|
| grant types | `authorization_code`, `refresh_token` |
| PKCE | обов'язковий (`S256`) |
| scopes | `openid`, `profile` |
| згода користувача | не потрібна |
| access token | 10 хвилин |
| refresh token | 7 днів, при оновленні видається новий |

Клієнти, авторизації й згоди зберігаються в PostgreSQL (`oauth2_*`).

### Claims access-токена

| Claim | Значення |
|---|---|
| `uid` | UUID користувача |
| `authorities` | ролі й права користувача лише для клієнта, що запитав токен, без префікса (`ROLE_USER`, `profile:read`) |

### Приклад: отримання токена вручну

1. Відкрий у браузері (один рядок), увійди користувачем і скопіюй `code` з адреси redirect:
   ```
   http://localhost:8080/oauth2/authorize?response_type=code&client_id=scrt-bff&scope=openid&redirect_uri=http://localhost:8082/login/oauth2/code/scrt&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
   ```
2. Обміняй `code` на токен і виклич `/api/me` (PowerShell; `code_verifier` відповідає `code_challenge` вище):
   ```powershell
   $basic = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("scrt-bff:dev-secret-change-me"))
   $tok = Invoke-RestMethod -Method Post -Uri http://localhost:8080/oauth2/token `
     -Headers @{Authorization="Basic $basic"} `
     -Body @{grant_type="authorization_code"; code="<CODE>"; redirect_uri="http://localhost:8082/login/oauth2/code/scrt"; code_verifier="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}
   Invoke-RestMethod http://localhost:8080/api/me -Headers @{Authorization="Bearer $($tok.access_token)"}
   ```
   `code` одноразовий і живе кілька хвилин.

## Ролі та права

Ролі й права прив'язані до застосунку (`application.client_id`), тому один користувач може мати різні ролі в різних проєктах.

Початкові дані (застосунок `scrt-bff`):

| Роль | Права |
|---|---|
| `USER` | `profile:read`, `profile:write` |
| `ADMIN` | `profile:read`, `profile:write`, `users:manage` |

## База даних

Міграції Liquibase: `identity-service/src/main/resources/db/changelog`. Первинні ключі UUID.

| Таблиця | Призначення |
|---|---|
| `app_user` | користувачі |
| `application` | застосунки (клієнти) |
| `role`, `permission` | ролі й права застосунку |
| `user_role`, `role_permission` | зв'язки |
| `audit_event` | журнал подій |
| `oauth2_registered_client`, `oauth2_authorization`, `oauth2_authorization_consent` | таблиці Spring Authorization Server |

## Тести

```
./mvnw -pl identity-service test
```
Потрібен запущений Docker (Testcontainers).Read...
