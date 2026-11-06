# identity-service

Đăng nhập, phát JWT, RBAC theo role cho nền tảng CoreFlows. Là nơi duy nhất lưu `email`/`password_hash`
(xem `CoreFlows-ERD-Data-Dictionary.md` §1, BR-8.1 → BR-8.3, BR-10.1, FR-28).

## Kiến trúc: Hexagonal, multi-module Gradle

```
apps  ──► api   ──► core
  │                  ▲
  └─────► infra ─────┘
```

| Module  | Vai trò | Nội dung |
|---------|---------|----------|
| `core`  | Domain + application | `User`, `UserRole`, `UserStatus`, domain exceptions; use case (`port.in`), port outbound (`port.out`), `AuthService`, `UserManagementService`. **Pure Java** — không phụ thuộc framework |
| `api`   | Inbound adapter | REST controllers, DTO, `GlobalExceptionHandler` (ProblemDetail), `SecurityConfig` (resource server + RBAC), JWKS endpoint |
| `infra` | Outbound adapter | JPA/PostgreSQL (`UserPersistenceAdapter`, `AuditableJpaEntity` + JPA auditing), bản sao Liquibase changelog (chạy local), BCrypt, phát JWT RS256 (`JwtTokenIssuerAdapter`, `JwtKeyConfig`) |
| `apps`  | Bootstrap | `IdentityServiceApplication`, wiring bean use case (`UseCaseConfig`), tạo admin đầu tiên, `application.yml` |

`api` và `infra` không thấy nhau; chiều phụ thuộc được Gradle ép ở compile-time.

## API

| Method | Path | Quyền |
|--------|------|-------|
| POST | `/api/v1/auth/register` | public — chỉ role `BUSINESS`/`KOC` |
| POST | `/api/v1/auth/login` | public → `{accessToken, tokenType, expiresAt}` |
| GET | `/api/v1/users/me` | đã đăng nhập |
| PUT | `/api/v1/users/me/password` | đã đăng nhập |
| GET | `/api/v1/users?role=&status=&businessProfileId=&page=&size=` | ADMIN, MODERATOR |
| GET | `/api/v1/users/{id}` | ADMIN, MODERATOR |
| POST | `/api/v1/users` | ADMIN (tạo mọi role — BR-8.1) |
| PATCH | `/api/v1/users/{id}/role` | ADMIN |
| PATCH | `/api/v1/users/{id}/status` | ADMIN (mọi user), MODERATOR (chỉ business/koc — BR-10.1) |
| PUT | `/api/v1/users/{id}/business-profile` | ADMIN — gắn tenant (BR-8.3) |
| PUT | `/api/v1/users/{id}/koc-profile` | ADMIN — gắn koc_profile (claim `koc_profile_id`) |
| GET | `/.well-known/jwks.json` | public — public key để service khác verify JWT |

Swagger UI: `/swagger-ui.html`. Health: `/actuator/health`.

**JWT (RS256)** claims: `sub` (user id), `email`, `role` (`admin|moderator|business|koc`),
`business_profile_id` (chỉ khi role business), `koc_profile_id` (chỉ khi role koc). Service khác cấu hình:

```yaml
spring.security.oauth2.resourceserver.jwt.jwk-set-uri: http://identity-service/.well-known/jwks.json
```

## Biến môi trường

Xem `.env.example`. Quan trọng:

- `LIQUIBASE_ENABLED` — **mặc định `false`** (k8s: schema do Job `database-migration` chạy, database + user + password
  do `terraform-platform` tạo → Secret `db-credentials`). Chạy local thì set `true`: dùng bản sao changelog trong
  `infra/src/main/resources/db/changelog/` (copy từ `database-migration/changelog/identity/`, sửa bên đó trước).
- `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`
- `JWT_PRIVATE_KEY` / `JWT_PUBLIC_KEY` — PEM (PKCS#8 / X.509). Bỏ trống thì sinh key tạm (chỉ dev, 1 replica).
- `BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD` — tạo admin gốc nếu DB chưa có admin.

Sinh key:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out private.pem
openssl rsa -in private.pem -pubout -out public.pem
```

## Build & chạy

```bash
./gradlew build                      # compile + test
LIQUIBASE_ENABLED=true ./gradlew :apps:bootRun
./gradlew :apps:bootBuildImage --imageName=identity-service   # image local (buildpacks, không cần Dockerfile)
```

Image của CI dùng Dockerfile chung trong `ci-workflows`, repo này không có Dockerfile.

## CI/CD

`.github/workflows/ci-dev.yml` chỉ gọi workflow dùng chung `VodyaSimp/ci-workflows` (`service-ci.yml@main`):

- PR vào `main`: build + test + build thử Docker image.
- Merge vào `main`: push `ghcr.io/<owner>/identity-service:<sha>` → bump `application-workload/env/dev/identity-service/values.yaml` → ArgoCD sync dev.

Cần secret `GITOPS_TOKEN` trong repo này. Chi tiết và quy ước xem README của `ci-workflows`.

## Ghi chú thiết kế

- `role`/`status` lưu `varchar` + CHECK constraint thay vì PostgreSQL enum (giá trị giống ERD: `admin`, `active`...) — dễ thêm giá trị bằng migration.
- `status`: `active` / `locked` / `banned` (State Machine 4) — `banned` là trạng thái cuối.
- Cột base `created_at` / `created_by` / `updated_at` / `updated_by`: JPA auditing điền, `*_by` = `sub` của JWT (null khi tự đăng ký).
- CHECK `business_profile_id IS NULL OR role = 'business'` giữ invariant tenant ở cả DB lẫn domain.
- Đổi role khỏi `business` sẽ xóa `business_profile_id`.
- **Chưa chốt:** luồng business-service gọi sang để gắn `business_profile_id` (hiện ADMIN gọi endpoint; nên chuyển sang event hoặc token service-to-service). Chưa có refresh token / revoke token.
