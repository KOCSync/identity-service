package com.coreflows.identity.core.domain.model;

import java.time.Instant;
import java.util.UUID;

/**
 * 4 cột base của mọi bảng: created_at/created_by/updated_at/updated_by.
 * Persistence (JPA auditing) điền giá trị thật lúc lưu; *_by = user id trong JWT, null = hệ thống / tự đăng ký.
 */
public record AuditInfo(Instant createdAt, UUID createdBy, Instant updatedAt, UUID updatedBy) {

    /** Object mới tạo trong domain, chưa lưu. */
    public static AuditInfo createdAt(Instant now) {
        return new AuditInfo(now, null, now, null);
    }
}
