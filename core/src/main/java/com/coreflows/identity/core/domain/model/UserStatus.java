package com.coreflows.identity.core.domain.model;

import java.util.Arrays;

/**
 * State Machine 4 — Admin/Moderator khóa tạm (locked) hoặc cấm vĩnh viễn (banned) tài khoản (BR-8.1, BR-10.1).
 */
public enum UserStatus {
    ACTIVE("active"),
    LOCKED("locked"),
    /** Trạng thái cuối — không mở lại được. */
    BANNED("banned");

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
