package com.coreflows.identity.api.web;

import com.coreflows.identity.api.web.support.TestJwt;
import com.coreflows.identity.api.web.support.WebSliceTestBase;
import com.coreflows.identity.core.domain.model.UserRole;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import java.util.stream.Stream;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Token hỏng / không hợp lệ trên endpoint cần JWT (GET /users/me, POST /auth/refresh).
 * Decoder test cùng cấu hình với JwtKeyConfig: RS256 + issuer + exp/nbf (lệch giờ cho phép 60s).
 */
class JwtAuthenticationRequestTest extends WebSliceTestBase {

    private static final String ME = "/api/v1/users/me";
    private static final String REFRESH = "/api/v1/auth/refresh";

    static Stream<Arguments> tokenHong() {
        UUID sub = UUID.randomUUID();
        Instant now = Instant.now();
        String valid = TestJwt.token(sub, "koc");
        String[] parts = valid.split("\\.");
        return Stream.of(
                Arguments.of("thiếu scheme Bearer", valid),
                Arguments.of("Bearer rỗng", "Bearer "),
                Arguments.of("Bearer chỉ khoảng trắng", "Bearer    "),
                Arguments.of("chuỗi rác", "Bearer garbage"),
                Arguments.of("thiếu phần chữ ký", "Bearer " + parts[0] + "." + parts[1]),
                Arguments.of("chữ ký bị sửa", "Bearer " + parts[0] + "." + parts[1] + "." + parts[2].substring(0, parts[2].length() - 4) + "AAAA"),
                Arguments.of("payload bị sửa", "Bearer " + parts[0] + ".eyJzdWIiOiJ4In0." + parts[2]),
                Arguments.of("base64 hỏng", "Bearer @@@.###.$$$"),
                Arguments.of("ký bằng khoá lạ", "Bearer " + TestJwt.build(TestJwt.FOREIGN_KEY,
                        c -> c.subject(sub.toString()).claim("role", "koc"))),
                Arguments.of("alg=none", "Bearer " + TestJwt.unsigned(sub, "admin")),
                Arguments.of("hết hạn", "Bearer " + TestJwt.build(c -> c.subject(sub.toString())
                        .issueTime(Date.from(now.minusSeconds(7200)))
                        .expirationTime(Date.from(now.minusSeconds(3600))))),
                Arguments.of("chưa tới nbf", "Bearer " + TestJwt.build(c -> c.subject(sub.toString())
                        .notBeforeTime(Date.from(now.plusSeconds(3600))))),
                Arguments.of("sai issuer", "Bearer " + TestJwt.build(c -> c.subject(sub.toString()).issuer("evil-issuer"))),
                Arguments.of("thiếu issuer", "Bearer " + TestJwt.build(c -> c.subject(sub.toString()).issuer(null))),
                Arguments.of("scheme Basic", "Basic dXNlcjpwYXNz"));
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @MethodSource("tokenHong")
    void token_hong_tra_401_o_users_me(String ignoredCase, String authorization) throws Exception {
        mvc.perform(get(ME).header("Authorization", authorization))
                .andExpect(status().isUnauthorized());
        verifyNoInteractions(getUserQuery);
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @MethodSource("tokenHong")
    void token_hong_tra_401_o_refresh(String ignoredCase, String authorization) throws Exception {
        mvc.perform(post(REFRESH).header("Authorization", authorization))
                .andExpect(status().isUnauthorized());
        verifyNoInteractions(authenticateUseCase);
    }

    @Test
    void khong_header_tra_401_kem_www_authenticate_bearer() throws Exception {
        mvc.perform(get(ME))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.startsWith("Bearer")));
    }

    @Test
    void token_het_han_trong_lech_gio_60s_van_chap_nhan() throws Exception {
        UUID sub = UUID.randomUUID();
        when(getUserQuery.getById(sub)).thenReturn(user(sub, UserRole.KOC, com.coreflows.identity.core.domain.model.UserStatus.ACTIVE));
        Instant now = Instant.now();
        String token = TestJwt.build(c -> c.subject(sub.toString()).claim("role", "koc")
                .issueTime(Date.from(now.minusSeconds(3600)))
                .expirationTime(Date.from(now.minusSeconds(10))));
        mvc.perform(get(ME).header("Authorization", "Bearer " + token)).andExpect(status().isOk());
    }

    @Test
    void token_khong_co_claim_role_van_vao_duoc_endpoint_chi_can_dang_nhap() throws Exception {
        UUID sub = UUID.randomUUID();
        when(getUserQuery.getById(sub)).thenReturn(user(sub, UserRole.KOC, com.coreflows.identity.core.domain.model.UserStatus.ACTIVE));
        String token = TestJwt.build(c -> c.subject(sub.toString()));
        mvc.perform(get(ME).header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(sub.toString()));
    }

    @Test
    void token_khong_co_role_bi_403_o_endpoint_admin() throws Exception {
        String token = TestJwt.build(c -> c.subject(UUID.randomUUID().toString()));
        mvc.perform(get("/api/v1/users").header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @ParameterizedTest
    @ValueSource(strings = {ME, REFRESH})
    void sub_khong_phai_uuid_tra_401(String path) throws Exception {
        // Token có chữ ký hợp lệ nhưng sub không phải id user -> token không hợp lệ (401), không phải lỗi request (400).
        String token = TestJwt.build(c -> c.subject("not-a-uuid").claim("role", "koc"));
        var request = path.equals(ME) ? get(path) : post(path);
        mvc.perform(request.header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
        verifyNoInteractions(authenticateUseCase, getUserQuery);
    }

    @Test
    void sub_rong_tra_401() throws Exception {
        String token = TestJwt.build(c -> c.subject("  ").claim("role", "koc"));
        mvc.perform(get(ME).header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
        verifyNoInteractions(getUserQuery);
    }

    @ParameterizedTest
    @ValueSource(strings = {ME, REFRESH})
    void thieu_sub_phai_tra_401(String path) throws Exception {
        String token = TestJwt.build(c -> c.claim("role", "koc"));
        var request = path.equals(ME) ? get(path) : post(path);
        mvc.perform(request.header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void role_claim_khong_phan_biet_hoa_thuong() throws Exception {
        when(getUserQuery.search(any(), any()))
                .thenReturn(new com.coreflows.identity.core.application.port.in.PageResult<>(java.util.List.of(), 0, 20, 0));
        mvc.perform(get("/api/v1/users").header("Authorization", TestJwt.bearer("Admin")))
                .andExpect(status().isOk());
    }
}
