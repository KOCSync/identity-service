package com.coreflows.identity.core.application.port.out;

/** Tên claim trong access token — dùng chung giữa bên phát (infra) và bên đọc (api). */
public final class TokenClaims {

    public static final String ROLE = "role";
    public static final String EMAIL = "email";
    /** Tenant boundary (BR-8.3) — chỉ có với role business. */
    public static final String BUSINESS_PROFILE_ID = "business_profile_id";

    private TokenClaims() {
    }
}
