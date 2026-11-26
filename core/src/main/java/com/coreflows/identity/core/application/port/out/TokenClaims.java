package com.coreflows.identity.core.application.port.out;

/** Tên claim trong access token — dùng chung giữa bên phát (infra) và bên đọc (api). */
public final class TokenClaims {

    public static final String ROLE = "role";
    public static final String EMAIL = "email";
    /** Tenant boundary (BR-8.3) — chỉ có với role business. */
    public static final String BUSINESS_PROFILE_ID = "business_profile_id";
    /** koc_profiles.id của user — chỉ có với role koc. */
    public static final String KOC_PROFILE_ID = "koc_profile_id";
    /** Trạng thái account lúc phát token (active/locked/banned) — tra trạng thái hiện hành qua internal API. */
    public static final String STATUS = "status";

    private TokenClaims() {
    }
}
