package com.coreflows.identity.core.domain.model;

import java.util.Arrays;

/**
 * 4 role cố định theo BR-8.2 — không có custom role.
 */
public enum UserRole {
    ADMIN("admin"),
    MODERATOR("moderator"),
    BUSINESS("business"),
    KOC("koc");

    private final String code;

    UserRole(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }

    /** Role người dùng được tự đăng ký; admin/moderator chỉ Admin tạo (BR-8.1). */
    public boolean isSelfRegistrable() {
        return this == BUSINESS || this == KOC;
    }

    public static UserRole fromCode(String code) {
        return Arrays.stream(values())
                .filter(r -> r.code.equalsIgnoreCase(code))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown user role: " + code));
    }
}
