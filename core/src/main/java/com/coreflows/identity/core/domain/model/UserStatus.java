package com.coreflows.identity.core.domain.model;

import java.util.Arrays;

/**
 * Admin/Moderator có thể khóa tài khoản (BR-8.1, BR-10.1).
 */
public enum UserStatus {
    ACTIVE("active"),
    LOCKED("locked");

    private final String code;

    UserStatus(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }

    public static UserStatus fromCode(String code) {
        return Arrays.stream(values())
                .filter(s -> s.code.equalsIgnoreCase(code))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown user status: " + code));
    }
}
