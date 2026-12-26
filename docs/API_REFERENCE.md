# API reference sinh từ router và DTO

Tạo lại bằng `python -m tools.export_contracts`. Ví dụ là fixture, chưa phải kết quả chạy nghiệp vụ. Input/output required/optional và kiểu chi tiết xem [OpenAPI](openapi.json).

| Method/path | Owner | Caller | Auth và ownership | Input -> Output |
|---|---|---|---|---|
| `POST /api/v1/auth/login` | N1 | dashboard | public; Tạo cookie session; rate limit IP; scrypt + lockout 5 lần sai/15 phút | LoginInput -> ParentSession |
| `GET /api/v1/auth/session` | N1 | dashboard | viewer; Session server-side; role và child scope | Không body -> ParentSession |
| `POST /api/v1/auth/logout` | N1 | dashboard/child-view | viewer; Hủy session phía server và cookie; CSRF | Không body -> Done |
| `POST /api/v1/auth/device/refresh` | N1 | agent | public; Refresh rotation, device binding, revoke; retry cùng key | RefreshInput -> DeviceCredentials |
| `POST /api/v1/auth/child-session` | N1 | tray handoff | public; Mã child-view do parent tạo; 8 ký tự, TTL 600s; namespace khác mã enroll thiết bị | ChildSessionInput -> ParentSession |
| `POST /api/v1/children` | N1 | dashboard | parent; parent_id lấy từ principal | ChildInput -> Child |
| `GET /api/v1/children` | N1 | dashboard | parent; Chỉ children thuộc parent | Không body -> ChildList |
| `GET /api/v1/children/{child_id}/devices` | N1 | dashboard/child-view | viewer; Chỉ đọc thiết bị thuộc hồ sơ mà phiên được phép xem | Không body -> DeviceList |
| `POST /api/v1/children/{child_id}/enrollment-codes` | N1 | dashboard | parent; Mã enroll 8 ký tự, 600 giây, dùng một lần | Không body -> EnrollmentCode |
| `POST /api/v1/children/{child_id}/view-codes` | N1 | dashboard | parent; Mã child-view 8 ký tự, 600 giây, dùng một lần, giới hạn đúng child | Không body -> EnrollmentCode |
| `POST /api/v1/enroll` | N1 | agent | public; Rate limit; tiêu thụ mã và lưu consent trong một transaction | EnrollmentInput -> DeviceCredentials |
| `GET /api/v1/devices/{device_id}` | N1 | agent | device; Device token chỉ truy cập đúng device_id | Không body -> Device |
| `POST /api/v1/devices/{device_id}/revoke` | N1 | dashboard | parent; Ownership qua device.child.parent_id, thu hồi toàn bộ token | Không body -> Done |
| `PUT /api/v1/children/{child_id}/policy` | N1 | dashboard | parent; Query ownership, If-Match version; audit cùng transaction | PolicyInput -> SignedPolicy |
| `GET /api/v1/children/{child_id}/policy` | N1 | dashboard/child-view | viewer; Query scope parent/child-view trước trả policy/version; N1 hiện thực | Không body -> PolicyView |
| `GET /api/v1/devices/{device_id}/policy` | N1 | agent | device; Bind device_id; signed payload; reject downgrade | Không body -> SignedPolicy |
| `POST /api/v1/devices/{device_id}/heartbeat` | N1 | agent | device; Không dùng heartbeat để cộng duration báo cáo | HeartbeatInput -> HeartbeatOutput |
| `POST /api/v1/devices/{device_id}/events` | N1 | agent | device; Event device/child khớp token, generation barrier, unique event_id | EventBatch -> BatchReceipt |
| `POST /api/v1/devices/{device_id}/commands` | N1 | dashboard | parent; Ownership; command_id bền vững; TTL | CommandInput -> Command |
| `POST /api/v1/devices/{device_id}/commands/{command_id}/ack` | N1 | agent | device; ACK body/path cùng command_id; chỉ lệnh của device | CommandAck -> Done |
| `POST /api/v1/devices/{device_id}/requests` | N1 | agent via IPC | device; child_id từ token; request_id unique; retry giữ nguyên body | ChildRequestInput -> ChildRequest |
| `GET /api/v1/children/{child_id}/requests` | N1 | dashboard/child-view | viewer; Parent sở hữu child hoặc viewer bị scope đúng child | Không body -> RequestList |
| `POST /api/v1/children/{child_id}/requests` | N1 | child-view web | viewer; CSRF, child/session/device ownership; tạo request, không áp lệnh trực tiếp | WebChildRequest -> ChildRequest |
| `POST /api/v1/children/{child_id}/requests/{request_id}/decision` | N1 | dashboard | parent; Ownership request/child; quyết định và command cùng transaction | RequestDecision -> ChildRequest |
| `GET /api/v1/children/{child_id}/audit` | N1 | dashboard/child-view/agent IPC | reader; Query scoped; cookie hoặc device map child-view; che source_ip cho child-view | Không body -> AuditPage |
| `DELETE /api/v1/children/{child_id}/data` | N1 | dashboard | parent; Purge generation tăng, server purge + pending agent + tombstone | Không body -> DeletionJob |
| `GET /api/v1/children/{child_id}/deletions/{deletion_id}` | N1 | dashboard | parent; Ownership; chỉ completed khi mọi device ACK purge | Không body -> DeletionJob |
| `POST /api/v1/devices/{device_id}/deletions/ack` | N1 | agent | device; ACK generation sau khi xóa cache, outbox, command ledger cũ | DeletionAck -> Done |
| `GET /api/v1/children/{child_id}/proxy-config` | N1 | dashboard | parent; Tùy chọn, tắt mặc định; signed-device transport chờ D10 review | Không body -> ProxyConfig |
| `PUT /api/v1/children/{child_id}/proxy-config` | N1 | dashboard | parent; Tùy chọn; ownership + CSRF + audit; chưa phát hành tới agent | ProxyConfig -> ProxyConfig |
| `GET /api/v1/children/{child_id}/reports` | N3 | dashboard/child-view/agent IPC | reader; ScopedSession N1 giới hạn child trước aggregation N3; cookie hoặc device read-only | Không body -> ActivityReport |
| `GET /api/v1/children/{child_id}` | N1 | dashboard/child-view | viewer; Query scope trước trả biệt danh; ngoài scope 404 | Không body -> Child |

## POST /api/v1/auth/login

Owner N1. Caller dashboard. Auth `public`. Tạo cookie session; rate limit IP; scrypt + lockout 5 lần sai/15 phút.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "username": "fixture-parent",
  "password": "**********"
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "principal": {
    "actor_id": "00000000-0000-4000-8000-000000000001",
    "parent_id": "00000000-0000-4000-8000-000000000001",
    "role": "parent",
    "child_ids": [
      "00000000-0000-4000-8000-000000000001"
    ]
  },
  "expires_at": "2026-12-05T12:00:00Z",
  "csrf_token": "fixture-00000000000000000000000000000000"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/auth/session

Owner N1. Caller dashboard. Auth `viewer`. Session server-side; role và child scope.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "principal": {
    "actor_id": "00000000-0000-4000-8000-000000000001",
    "parent_id": "00000000-0000-4000-8000-000000000001",
    "role": "parent",
    "child_ids": [
      "00000000-0000-4000-8000-000000000001"
    ]
  },
  "expires_at": "2026-12-05T12:00:00Z",
  "csrf_token": "fixture-00000000000000000000000000000000"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/auth/logout

Owner N1. Caller dashboard/child-view. Auth `viewer`. Hủy session phía server và cookie; CSRF.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "completed": true
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/auth/device/refresh

Owner N1. Caller agent. Auth `public`. Refresh rotation, device binding, revoke; retry cùng key.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "device_id": "00000000-0000-4000-8000-000000000001",
  "refresh_token": "**********"
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "device_id": "00000000-0000-4000-8000-000000000001",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "access_token": "fixture-access-only",
  "refresh_token": "fixture-refresh-only",
  "expires_in_sec": 900,
  "purge_generation": 0,
  "hmac_key": null,
  "policy_key_version": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/auth/child-session

Owner N1. Caller tray handoff. Auth `public`. Mã child-view do parent tạo; 8 ký tự, TTL 600s; namespace khác mã enroll thiết bị.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "code": "VIEW1234"
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "principal": {
    "actor_id": "00000000-0000-4000-8000-000000000001",
    "parent_id": "00000000-0000-4000-8000-000000000001",
    "role": "parent",
    "child_ids": [
      "00000000-0000-4000-8000-000000000001"
    ]
  },
  "expires_at": "2026-12-05T12:00:00Z",
  "csrf_token": "fixture-00000000000000000000000000000000"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/children

Owner N1. Caller dashboard. Auth `parent`. parent_id lấy từ principal.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "display_name": "Biệt danh lab"
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "display_name": "Biệt danh lab",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "parent_id": "00000000-0000-4000-8000-000000000001"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children

Owner N1. Caller dashboard. Auth `parent`. Chỉ children thuộc parent.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "cursor",
    "in": "query",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "Cursor"
    }
  },
  {
    "name": "limit",
    "in": "query",
    "required": false,
    "schema": {
      "type": "integer",
      "maximum": 100,
      "minimum": 1,
      "default": 50,
      "title": "Limit"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "items": [
    {
      "schema_version": "1.0",
      "display_name": "Biệt danh lab",
      "child_id": "00000000-0000-4000-8000-000000000001",
      "parent_id": "00000000-0000-4000-8000-000000000001"
    }
  ],
  "next_cursor": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children/{child_id}/devices

Owner N1. Caller dashboard/child-view. Auth `viewer`. Chỉ đọc thiết bị thuộc hồ sơ mà phiên được phép xem.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "cursor",
    "in": "query",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "Cursor"
    }
  },
  {
    "name": "limit",
    "in": "query",
    "required": false,
    "schema": {
      "type": "integer",
      "maximum": 100,
      "minimum": 1,
      "default": 50,
      "title": "Limit"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "items": [
    {
      "schema_version": "1.0",
      "device_id": "00000000-0000-4000-8000-000000000001",
      "child_id": "00000000-0000-4000-8000-000000000001",
      "display_name": "Máy lab",
      "revoked": false,
      "policy_version": 1,
      "purge_generation": 0
    }
  ],
  "next_cursor": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/children/{child_id}/enrollment-codes

Owner N1. Caller dashboard. Auth `parent`. Mã enroll 8 ký tự, 600 giây, dùng một lần.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "code": "ABCD1234",
  "expires_at": "2026-12-05T00:10:00Z"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/children/{child_id}/view-codes

Owner N1. Caller dashboard. Auth `parent`. Mã child-view 8 ký tự, 600 giây, dùng một lần, giới hạn đúng child.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "code": "ABCD1234",
  "expires_at": "2026-12-05T00:10:00Z"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/enroll

Owner N1. Caller agent. Auth `public`. Rate limit; tiêu thụ mã và lưu consent trong một transaction.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "code": "ABCD1234",
  "fingerprint_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "display_name": "Máy lab"
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "device_id": "00000000-0000-4000-8000-000000000001",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "access_token": "fixture-access-only",
  "refresh_token": "fixture-refresh-only",
  "expires_in_sec": 900,
  "purge_generation": 0,
  "hmac_key": null,
  "policy_key_version": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/devices/{device_id}

Owner N1. Caller agent. Auth `device`. Device token chỉ truy cập đúng device_id.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "device_id": "00000000-0000-4000-8000-000000000001",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "display_name": "Máy lab",
  "revoked": false,
  "policy_version": 1,
  "purge_generation": 0
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/devices/{device_id}/revoke

Owner N1. Caller dashboard. Auth `parent`. Ownership qua device.child.parent_id, thu hồi toàn bộ token.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "completed": true
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## PUT /api/v1/children/{child_id}/policy

Owner N1. Caller dashboard. Auth `parent`. Query ownership, If-Match version; audit cùng transaction.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "If-Match",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "title": "If-Match"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "quota": {
    "weekday_sec": 5400,
    "weekend_sec": 7200
  },
  "schedule": {
    "timezone": "UTC",
    "allowed": [
      [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true
      ],
      [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true
      ],
      [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true
      ],
      [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true
      ],
      [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true
      ],
      [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true
      ],
      [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true
      ]
    ]
  },
  "app_rules": [
    {
      "process_name": "notepad.exe",
      "executable_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "action": "block",
      "reason": "Luật mẫu trong lab",
      "set_by": "00000000-0000-4000-8000-000000000001"
    }
  ],
  "domain_rules": [
    {
      "domain": "example.com",
      "include_subdomains": true,
      "action": "block",
      "reason": "Miền thử nghiệm trung tính",
      "set_by": "00000000-0000-4000-8000-000000000001"
    }
  ],
  "category_rules": [
    {
      "category": "education",
      "action": "allow"
    },
    {
      "category": "entertainment",
      "action": "allow"
    },
    {
      "category": "social",
      "action": "allow"
    },
    {
      "category": "games",
      "action": "allow"
    },
    {
      "category": "age_inappropriate",
      "action": "allow"
    },
    {
      "category": "unclassified",
      "action": "allow"
    }
  ],
  "safesearch": true
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "payload": {
    "schema_version": "1.0",
    "quota": {
      "weekday_sec": 5400,
      "weekend_sec": 7200
    },
    "schedule": {
      "timezone": "UTC",
      "allowed": [
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ]
      ]
    },
    "app_rules": [
      {
        "process_name": "notepad.exe",
        "executable_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "action": "block",
        "reason": "Luật mẫu trong lab",
        "set_by": "00000000-0000-4000-8000-000000000001"
      }
    ],
    "domain_rules": [
      {
        "domain": "example.com",
        "include_subdomains": true,
        "action": "block",
        "reason": "Miền thử nghiệm trung tính",
        "set_by": "00000000-0000-4000-8000-000000000001"
      }
    ],
    "category_rules": [
      {
        "category": "education",
        "action": "allow"
      },
      {
        "category": "entertainment",
        "action": "allow"
      },
      {
        "category": "social",
        "action": "allow"
      },
      {
        "category": "games",
        "action": "allow"
      },
      {
        "category": "age_inappropriate",
        "action": "allow"
      },
      {
        "category": "unclassified",
        "action": "allow"
      }
    ],
    "safesearch": true,
    "policy_id": "00000000-0000-4000-8000-000000000001",
    "child_id": "00000000-0000-4000-8000-000000000001",
    "device_id": "00000000-0000-4000-8000-000000000001",
    "version": 1,
    "effective_at": "2026-12-05T00:00:00Z",
    "expires_at": "2026-12-12T00:00:00Z",
    "key_version": "fixture-v1"
  },
  "signature": "dd79722374103317a94703dd083bc708838bb0551f61f00004854b2da2bb55aa"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children/{child_id}/policy

Owner N1. Caller dashboard/child-view. Auth `viewer`. Query scope parent/child-view trước trả policy/version; N1 hiện thực.

Timeout 10s. Retry/idempotency — GET retry 1/2/4s; không ghi dữ liệu. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "version": 1,
  "policy": {
    "schema_version": "1.0",
    "quota": {
      "weekday_sec": 5400,
      "weekend_sec": 7200
    },
    "schedule": {
      "timezone": "UTC",
      "allowed": [
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ]
      ]
    },
    "app_rules": [
      {
        "process_name": "notepad.exe",
        "executable_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "action": "block",
        "reason": "Luật mẫu trong lab",
        "set_by": "00000000-0000-4000-8000-000000000001"
      }
    ],
    "domain_rules": [
      {
        "domain": "example.com",
        "include_subdomains": true,
        "action": "block",
        "reason": "Miền thử nghiệm trung tính",
        "set_by": "00000000-0000-4000-8000-000000000001"
      }
    ],
    "category_rules": [
      {
        "category": "education",
        "action": "allow"
      },
      {
        "category": "entertainment",
        "action": "allow"
      },
      {
        "category": "social",
        "action": "allow"
      },
      {
        "category": "games",
        "action": "allow"
      },
      {
        "category": "age_inappropriate",
        "action": "allow"
      },
      {
        "category": "unclassified",
        "action": "allow"
      }
    ],
    "safesearch": true
  }
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/devices/{device_id}/policy

Owner N1. Caller agent. Auth `device`. Bind device_id; signed payload; reject downgrade.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "payload": {
    "schema_version": "1.0",
    "quota": {
      "weekday_sec": 5400,
      "weekend_sec": 7200
    },
    "schedule": {
      "timezone": "UTC",
      "allowed": [
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ],
        [
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true,
          true
        ]
      ]
    },
    "app_rules": [
      {
        "process_name": "notepad.exe",
        "executable_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "action": "block",
        "reason": "Luật mẫu trong lab",
        "set_by": "00000000-0000-4000-8000-000000000001"
      }
    ],
    "domain_rules": [
      {
        "domain": "example.com",
        "include_subdomains": true,
        "action": "block",
        "reason": "Miền thử nghiệm trung tính",
        "set_by": "00000000-0000-4000-8000-000000000001"
      }
    ],
    "category_rules": [
      {
        "category": "education",
        "action": "allow"
      },
      {
        "category": "entertainment",
        "action": "allow"
      },
      {
        "category": "social",
        "action": "allow"
      },
      {
        "category": "games",
        "action": "allow"
      },
      {
        "category": "age_inappropriate",
        "action": "allow"
      },
      {
        "category": "unclassified",
        "action": "allow"
      }
    ],
    "safesearch": true,
    "policy_id": "00000000-0000-4000-8000-000000000001",
    "child_id": "00000000-0000-4000-8000-000000000001",
    "device_id": "00000000-0000-4000-8000-000000000001",
    "version": 1,
    "effective_at": "2026-12-05T00:00:00Z",
    "expires_at": "2026-12-12T00:00:00Z",
    "key_version": "fixture-v1"
  },
  "signature": "dd79722374103317a94703dd083bc708838bb0551f61f00004854b2da2bb55aa"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/devices/{device_id}/heartbeat

Owner N1. Caller agent. Auth `device`. Không dùng heartbeat để cộng duration báo cáo.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "policy_version": 1,
  "used_today_sec": 60,
  "purge_generation": 0,
  "agent_state": "ready",
  "tray_visible": true
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "server_time": "2026-12-05T00:00:00Z",
  "policy_version": 1,
  "purge_generation": 0,
  "commands": [
    {
      "schema_version": "1.0",
      "kind": "add_time",
      "additional_sec": 900,
      "command_id": "00000000-0000-4000-8000-000000000001",
      "device_id": "00000000-0000-4000-8000-000000000001",
      "issued_at": "2026-12-05T00:00:00Z",
      "expires_at": "2026-12-05T00:05:00Z",
      "purge_generation": 0
    }
  ]
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/devices/{device_id}/events

Owner N1. Caller agent. Auth `device`. Event device/child khớp token, generation barrier, unique event_id.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "batch_id": "00000000-0000-4000-8000-000000000001",
  "purge_generation": 0,
  "items": [
    {
      "event_id": "00000000-0000-4000-8000-000000000001",
      "event": {
        "ts": "2026-12-05T00:00:00Z",
        "device_id": "00000000-0000-4000-8000-000000000001",
        "child_id": "00000000-0000-4000-8000-000000000001",
        "type": "app_stop",
        "subject": "notepad.exe",
        "duration_sec": 60,
        "policy_id": "00000000-0000-4000-8000-000000000001"
      }
    }
  ]
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "batch_id": "00000000-0000-4000-8000-000000000001",
  "items": [
    {
      "event_id": "00000000-0000-4000-8000-000000000001",
      "status": "accepted",
      "error_code": null
    }
  ]
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/devices/{device_id}/commands

Owner N1. Caller dashboard. Auth `parent`. Ownership; command_id bền vững; TTL.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "kind": "add_time",
  "additional_sec": 900
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "kind": "add_time",
  "additional_sec": 900,
  "command_id": "00000000-0000-4000-8000-000000000001",
  "device_id": "00000000-0000-4000-8000-000000000001",
  "issued_at": "2026-12-05T00:00:00Z",
  "expires_at": "2026-12-05T00:05:00Z",
  "purge_generation": 0
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/devices/{device_id}/commands/{command_id}/ack

Owner N1. Caller agent. Auth `device`. ACK body/path cùng command_id; chỉ lệnh của device.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  },
  {
    "name": "command_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Command Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "command_id": "00000000-0000-4000-8000-000000000001",
  "status": "applied",
  "applied_at": "2026-12-05T00:00:00Z",
  "error_code": null
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "completed": true
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/devices/{device_id}/requests

Owner N1. Caller agent via IPC. Auth `device`. child_id từ token; request_id unique; retry giữ nguyên body.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "request_id": "00000000-0000-4000-8000-000000000001",
  "kind": "more_time",
  "reason": "Con cần hoàn thành bài tập Toán.",
  "requested_sec": 900,
  "domain": null
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "request_id": "00000000-0000-4000-8000-000000000001",
  "kind": "more_time",
  "reason": "Con cần hoàn thành bài tập Toán.",
  "requested_sec": 900,
  "domain": null,
  "child_id": "00000000-0000-4000-8000-000000000001",
  "device_id": "00000000-0000-4000-8000-000000000001",
  "status": "pending",
  "response_reason": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children/{child_id}/requests

Owner N1. Caller dashboard/child-view. Auth `viewer`. Parent sở hữu child hoặc viewer bị scope đúng child.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "cursor",
    "in": "query",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "Cursor"
    }
  },
  {
    "name": "limit",
    "in": "query",
    "required": false,
    "schema": {
      "type": "integer",
      "maximum": 100,
      "minimum": 1,
      "default": 50,
      "title": "Limit"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "items": [
    {
      "schema_version": "1.0",
      "request_id": "00000000-0000-4000-8000-000000000001",
      "kind": "more_time",
      "reason": "Con cần hoàn thành bài tập Toán.",
      "requested_sec": 900,
      "domain": null,
      "child_id": "00000000-0000-4000-8000-000000000001",
      "device_id": "00000000-0000-4000-8000-000000000001",
      "status": "pending",
      "response_reason": null
    }
  ],
  "next_cursor": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/children/{child_id}/requests

Owner N1. Caller child-view web. Auth `viewer`. CSRF, child/session/device ownership; tạo request, không áp lệnh trực tiếp.

Timeout 10s. Retry/idempotency — Cùng Idempotency-Key và request_id. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "request_id": "00000000-0000-4000-8000-000000000001",
  "kind": "more_time",
  "reason": "Con cần hoàn thành bài tập Toán.",
  "requested_sec": 900,
  "domain": null,
  "device_id": "00000000-0000-4000-8000-000000000001"
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "request_id": "00000000-0000-4000-8000-000000000001",
  "kind": "more_time",
  "reason": "Con cần hoàn thành bài tập Toán.",
  "requested_sec": 900,
  "domain": null,
  "child_id": "00000000-0000-4000-8000-000000000001",
  "device_id": "00000000-0000-4000-8000-000000000001",
  "status": "pending",
  "response_reason": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/children/{child_id}/requests/{request_id}/decision

Owner N1. Caller dashboard. Auth `parent`. Ownership request/child; quyết định và command cùng transaction.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "request_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Request Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "decision": "approved",
  "reason": "Hoàn thành bài học"
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "request_id": "00000000-0000-4000-8000-000000000001",
  "kind": "more_time",
  "reason": "Con cần hoàn thành bài tập Toán.",
  "requested_sec": 900,
  "domain": null,
  "child_id": "00000000-0000-4000-8000-000000000001",
  "device_id": "00000000-0000-4000-8000-000000000001",
  "status": "pending",
  "response_reason": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children/{child_id}/audit

Owner N1. Caller dashboard/child-view/agent IPC. Auth `reader`. Query scoped; cookie hoặc device map child-view; che source_ip cho child-view.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "cursor",
    "in": "query",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "Cursor"
    }
  },
  {
    "name": "limit",
    "in": "query",
    "required": false,
    "schema": {
      "type": "integer",
      "maximum": 100,
      "minimum": 1,
      "default": 50,
      "title": "Limit"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "items": [
    {
      "audit_id": "00000000-0000-4000-8000-000000000001",
      "actor_id": "00000000-0000-4000-8000-000000000001",
      "child_id": "00000000-0000-4000-8000-000000000001",
      "ts": "2026-12-05T00:00:00Z",
      "source_ip": "192.0.2.1",
      "policy_before": null,
      "policy_after": {
        "schema_version": "1.0",
        "quota": {
          "weekday_sec": 5400,
          "weekend_sec": 7200
        },
        "schedule": {
          "timezone": "UTC",
          "allowed": [
            [
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true
            ],
            [
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true
            ],
            [
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true
            ],
            [
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true
            ],
            [
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true
            ],
            [
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true
            ],
            [
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true,
              true
            ]
          ]
        },
        "app_rules": [
          {
            "process_name": "notepad.exe",
            "executable_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "action": "block",
            "reason": "Luật mẫu trong lab",
            "set_by": "00000000-0000-4000-8000-000000000001"
          }
        ],
        "domain_rules": [
          {
            "domain": "example.com",
            "include_subdomains": true,
            "action": "block",
            "reason": "Miền thử nghiệm trung tính",
            "set_by": "00000000-0000-4000-8000-000000000001"
          }
        ],
        "category_rules": [
          {
            "category": "education",
            "action": "allow"
          },
          {
            "category": "entertainment",
            "action": "allow"
          },
          {
            "category": "social",
            "action": "allow"
          },
          {
            "category": "games",
            "action": "allow"
          },
          {
            "category": "age_inappropriate",
            "action": "allow"
          },
          {
            "category": "unclassified",
            "action": "allow"
          }
        ],
        "safesearch": true
      }
    }
  ],
  "next_cursor": null
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## DELETE /api/v1/children/{child_id}/data

Owner N1. Caller dashboard. Auth `parent`. Purge generation tăng, server purge + pending agent + tombstone.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "deletion_id": "00000000-0000-4000-8000-000000000001",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "purge_generation": 1,
  "status": "pending_agent",
  "pending_device_ids": [
    "00000000-0000-4000-8000-000000000001"
  ]
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children/{child_id}/deletions/{deletion_id}

Owner N1. Caller dashboard. Auth `parent`. Ownership; chỉ completed khi mọi device ACK purge.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "deletion_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Deletion Id"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "deletion_id": "00000000-0000-4000-8000-000000000001",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "purge_generation": 1,
  "status": "pending_agent",
  "pending_device_ids": [
    "00000000-0000-4000-8000-000000000001"
  ]
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## POST /api/v1/devices/{device_id}/deletions/ack

Owner N1. Caller agent. Auth `device`. ACK generation sau khi xóa cache, outbox, command ledger cũ.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "device_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Device Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "purge_generation": 1,
  "deletion_id": "00000000-0000-4000-8000-000000000001"
}
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "completed": true
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children/{child_id}/proxy-config

Owner N1. Caller dashboard. Auth `parent`. Tùy chọn, tắt mặc định; signed-device transport chờ D10 review.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Route đang chờ hiện thực, trả501.

```json
{
  "schema_version": "1.0",
  "enabled": false,
  "rules": [
    {
      "domain": "example.com",
      "path_prefix": "/games",
      "action": "block",
      "reason": "Luật lab"
    }
  ]
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## PUT /api/v1/children/{child_id}/proxy-config

Owner N1. Caller dashboard. Auth `parent`. Tùy chọn; ownership + CSRF + audit; chưa phát hành tới agent.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "Idempotency-Key",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Idempotency-Key"
    }
  },
  {
    "name": "If-Match",
    "in": "header",
    "required": true,
    "schema": {
      "type": "string",
      "title": "If-Match"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
{
  "schema_version": "1.0",
  "enabled": false,
  "rules": [
    {
      "domain": "example.com",
      "path_prefix": "/games",
      "action": "block",
      "reason": "Luật lab"
    }
  ]
}
```

Response 200 minh họa. Route đang chờ hiện thực, trả501.

```json
{
  "schema_version": "1.0",
  "enabled": false,
  "rules": [
    {
      "domain": "example.com",
      "path_prefix": "/games",
      "action": "block",
      "reason": "Luật lab"
    }
  ]
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children/{child_id}/reports

Owner N3. Caller dashboard/child-view/agent IPC. Auth `reader`. ScopedSession N1 giới hạn child trước aggregation N3; cookie hoặc device read-only.

Timeout 10s. Retry/idempotency — Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không retry 4xx trừ 429 Retry-After. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "start_day",
    "in": "query",
    "required": true,
    "schema": {
      "type": "string",
      "format": "date",
      "title": "Start Day"
    }
  },
  {
    "name": "end_day",
    "in": "query",
    "required": true,
    "schema": {
      "type": "string",
      "format": "date",
      "title": "End Day"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "timezone": "UTC",
  "days": [
    {
      "day": "2026-12-05",
      "active_sec": 60,
      "blocked_count": 1
    }
  ],
  "top_apps": [
    {
      "subject": "notepad.exe",
      "duration_sec": 60,
      "query_count": 0
    }
  ],
  "top_domains": [
    {
      "subject": "example.com",
      "duration_sec": 0,
      "query_count": 1
    }
  ]
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE


## GET /api/v1/children/{child_id}

Owner N1. Caller dashboard/child-view. Auth `viewer`. Query scope trước trả biệt danh; ngoài scope 404.

Timeout 10s. Retry/idempotency — GET retry 1/2/4s. Schema 1.0.

Các tham số ngoài body

```json
[
  {
    "name": "child_id",
    "in": "path",
    "required": true,
    "schema": {
      "type": "string",
      "format": "uuid",
      "title": "Child Id"
    }
  },
  {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": false,
    "schema": {
      "anyOf": [
        {
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "title": "X-Csrf-Token"
    }
  }
]
```

Body request minh họa

```json
null
```

Response 200 minh họa. Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live.

```json
{
  "schema_version": "1.0",
  "display_name": "Biệt danh lab",
  "child_id": "00000000-0000-4000-8000-000000000001",
  "parent_id": "00000000-0000-4000-8000-000000000001"
}
```

Status/error đã khai báo

200 Successful Response, 401 UNAUTHENTICATED, 403 FORBIDDEN_OR_CSRF, 404 NOT_FOUND_OR_OUT_OF_SCOPE, 409 CONFLICT_OR_STALE_GENERATION, 410 REVOKED_OR_PURGED, 422 VALIDATION_ERROR, 429 RATE_LIMITED, 501 NOT_IMPLEMENTED, 503 SERVICE_UNAVAILABLE
