package com.coreflows.identity.api.web;

import com.coreflows.identity.api.web.support.TestJwt;
import com.coreflows.identity.api.web.support.WebSliceTestBase;
import com.coreflows.identity.core.domain.exception.DomainRuleViolationException;
import com.coreflows.identity.core.domain.exception.UserNotFoundException;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.UUID;
import java.util.stream.Stream;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * /api/v1/internal/** (InternalController + InternalUserController): không cần JWT, xác thực bằng
 * X-Internal-Secret. Sai/thiếu secret -> OperationNotPermittedException -> 403.
 */
class InternalApiRequestTest extends WebSliceTestBase {

    private static final String BASE = "/api/v1/internal/users";

    private static MockHttpServletRequestBuilder ok(MockHttpServletRequestBuilder req) {
        return req.header(INTERNAL_HEADER, TestJwt.INTERNAL_HEADER_VALUE);
    }

    /** Mọi endpoint nội bộ, dựng request hợp lệ trừ header secret. */
    static Stream<Arguments> allEndpoints() {
        UUID id = UUID.randomUUID();
        Map<String, Supplier<MockHttpServletRequestBuilder>> endpoints = new LinkedHashMap<>();
        endpoints.put("GET status", () -> get(BASE + "/" + id + "/status"));
        endpoints.put("GET by-business-profile", () -> get(BASE + "/by-business-profile/" + id));
        endpoints.put("GET by-koc-profile", () -> get(BASE + "/by-koc-profile/" + id));
        endpoints.put("GET business-profile", () -> get(BASE + "/" + id + "/business-profile"));
        endpoints.put("PUT business-profile", () -> put(BASE + "/" + id + "/business-profile").contentType(JSON)
                .content("{\"businessProfileId\":\"" + UUID.randomUUID() + "\"}"));
        endpoints.put("PUT koc-profile", () -> put(BASE + "/" + id + "/koc-profile").contentType(JSON)
                .content("{\"kocProfileId\":\"" + UUID.randomUUID() + "\"}"));
        return endpoints.entrySet().stream().map(e -> Arguments.of(e.getKey(), e.getValue()));
    }

    static Stream<Arguments> badSecrets() {
        String good = TestJwt.INTERNAL_HEADER_VALUE;
        List<String> values = List.of("", " ", "wrong", good.toUpperCase(), good + " ", " " + good,
                good.substring(0, good.length() - 1), good + "x");
        return allEndpoints().flatMap(e -> values.stream().map(v -> Arguments.of(e.get()[0], e.get()[1], v)));
    }

    @Nested
    class Secret {

        @ParameterizedTest(name = "[{index}] {0}")
        @MethodSource("com.coreflows.identity.api.web.InternalApiRequestTest#allEndpoints")
        void thieu_header_tra_403(String ignoredName, Supplier<MockHttpServletRequestBuilder> req) throws Exception {
            mvc.perform(req.get()).andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.detail").value("Invalid internal secret"));
            verifyNoInteractions(getUserQuery, manageUserUseCase);
        }

        @ParameterizedTest(name = "[{index}] {0} secret=''{2}''")
        @MethodSource("com.coreflows.identity.api.web.InternalApiRequestTest#badSecrets")
        void sai_secret_tra_403(String ignoredName, Supplier<MockHttpServletRequestBuilder> req, String secret) throws Exception {
            mvc.perform(req.get().header(INTERNAL_HEADER, secret)).andExpect(status().isForbidden());
            verifyNoInteractions(getUserQuery, manageUserUseCase);
        }

        @Test
        void jwt_admin_khong_thay_duoc_secret() throws Exception {
            mvc.perform(get(BASE + "/" + UUID.randomUUID() + "/status").header("Authorization", TestJwt.bearer("admin")))
                    .andExpect(status().isForbidden());
            verifyNoInteractions(getUserQuery);
        }

        @Test
        void bearer_hong_kem_secret_dung_bi_401_o_filter() throws Exception {
            // Hành vi hiện tại: BearerTokenAuthenticationFilter chặn token hỏng kể cả trên path permitAll.
            mvc.perform(ok(get(BASE + "/" + UUID.randomUUID() + "/status")).header("Authorization", "Bearer garbage"))
                    .andExpect(status().isUnauthorized());
        }
    }

    @Nested
    class GetStatus {

        @ParameterizedTest
        @ValueSource(strings = {"ACTIVE", "LOCKED", "BANNED"})
        void tra_code_trang_thai_chu_thuong(UserStatus st) throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenReturn(user(id, UserRole.KOC, st));
            mvc.perform(ok(get(BASE + "/" + id + "/status")))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value(st.code()));
        }

        @Test
        void khong_can_jwt() throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenReturn(user(id, UserRole.BUSINESS, UserStatus.ACTIVE));
            mvc.perform(ok(get(BASE + "/" + id + "/status"))).andExpect(status().isOk());
        }

        @Test
        void khong_tim_thay_tra_404() throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenThrow(new UserNotFoundException(id));
            mvc.perform(ok(get(BASE + "/" + id + "/status"))).andExpect(status().isNotFound());
        }

        @ParameterizedTest
        @ValueSource(strings = {"not-a-uuid", "123", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"})
        void uuid_sai_tra_400(String id) throws Exception {
            mvc.perform(ok(get(BASE + "/" + id + "/status"))).andExpect(status().isBadRequest());
            verifyNoInteractions(getUserQuery);
        }

        @Test
        void post_tra_405() throws Exception {
            mvc.perform(ok(post(BASE + "/" + UUID.randomUUID() + "/status"))).andExpect(status().isMethodNotAllowed());
        }
    }

    @Nested
    class ByProfile {

        @Test
        void by_business_profile_tra_id_email() throws Exception {
            UUID bp = UUID.randomUUID();
            User u = user(UserRole.BUSINESS);
            when(getUserQuery.getByBusinessProfileId(bp)).thenReturn(u);
            mvc.perform(ok(get(BASE + "/by-business-profile/" + bp)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(u.getId().toString()))
                    .andExpect(jsonPath("$.email").value("business@example.com"));
        }

        @Test
        void by_koc_profile_tra_id_email() throws Exception {
            UUID kp = UUID.randomUUID();
            User u = user(UserRole.KOC);
            when(getUserQuery.getByKocProfileId(kp)).thenReturn(u);
            mvc.perform(ok(get(BASE + "/by-koc-profile/" + kp)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(u.getId().toString()))
                    .andExpect(jsonPath("$.email").value("koc@example.com"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"by-business-profile", "by-koc-profile"})
        void khong_tim_thay_tra_404(String path) throws Exception {
            when(getUserQuery.getByBusinessProfileId(any())).thenThrow(new UserNotFoundException("not found"));
            when(getUserQuery.getByKocProfileId(any())).thenThrow(new UserNotFoundException("not found"));
            mvc.perform(ok(get(BASE + "/" + path + "/" + UUID.randomUUID()))).andExpect(status().isNotFound());
        }

        @ParameterizedTest
        @ValueSource(strings = {"by-business-profile", "by-koc-profile"})
        void uuid_sai_tra_400(String path) throws Exception {
            mvc.perform(ok(get(BASE + "/" + path + "/not-a-uuid"))).andExpect(status().isBadRequest());
            verifyNoInteractions(getUserQuery);
        }
    }

    @Nested
    class GetBusinessProfile {

        @Test
        void user_business_tra_profile_id() throws Exception {
            UUID id = UUID.randomUUID();
            User u = user(id, UserRole.BUSINESS, UserStatus.ACTIVE);
            when(getUserQuery.getById(id)).thenReturn(u);
            mvc.perform(ok(get(BASE + "/" + id + "/business-profile")))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.businessProfileId").value(u.getBusinessProfileId().toString()));
        }

        @Test
        void user_chua_gan_tra_null() throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenReturn(user(id, UserRole.KOC, UserStatus.ACTIVE));
            mvc.perform(ok(get(BASE + "/" + id + "/business-profile")))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.businessProfileId").isEmpty());
        }

        @Test
        void khong_tim_thay_tra_404() throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenThrow(new UserNotFoundException(id));
            mvc.perform(ok(get(BASE + "/" + id + "/business-profile"))).andExpect(status().isNotFound());
        }
    }

    @Nested
    class LinkProfiles {

        static Stream<Arguments> endpoints() {
            return Stream.of(Arguments.of("business-profile", "businessProfileId"),
                    Arguments.of("koc-profile", "kocProfileId"));
        }

        @Test
        void gan_business_profile_tra_200() throws Exception {
            UUID id = UUID.randomUUID();
            UUID bp = UUID.randomUUID();
            when(manageUserUseCase.linkBusinessProfile(id, bp)).thenReturn(user(id, UserRole.BUSINESS, UserStatus.ACTIVE));
            mvc.perform(ok(put(BASE + "/" + id + "/business-profile")).contentType(JSON)
                            .content("{\"businessProfileId\":\"" + bp + "\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(id.toString()))
                    .andExpect(jsonPath("$.role").value("BUSINESS"));
        }

        @Test
        void gan_koc_profile_tra_200() throws Exception {
            UUID id = UUID.randomUUID();
            UUID kp = UUID.randomUUID();
            when(manageUserUseCase.linkKocProfile(id, kp)).thenReturn(user(id, UserRole.KOC, UserStatus.ACTIVE));
            mvc.perform(ok(put(BASE + "/" + id + "/koc-profile")).contentType(JSON)
                            .content("{\"kocProfileId\":\"" + kp + "\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.role").value("KOC"));
        }

        @ParameterizedTest
        @MethodSource("endpoints")
        void body_sai_tra_400(String path, String field) throws Exception {
            for (String json : List.of("{}", "{\"" + field + "\":null}", "{\"" + field + "\":\"\"}",
                    "{\"" + field + "\":\"not-a-uuid\"}", "{\"" + field + "\":42}", "{\"" + field + "\":{}}",
                    "{\"" + field + "\":", "", "[]")) {
                mvc.perform(ok(put(BASE + "/" + UUID.randomUUID() + "/" + path)).contentType(JSON).content(json))
                        .andExpect(status().isBadRequest());
            }
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @MethodSource("endpoints")
        void uuid_path_sai_tra_400(String path, String field) throws Exception {
            mvc.perform(ok(put(BASE + "/not-a-uuid/" + path)).contentType(JSON)
                            .content("{\"" + field + "\":\"" + UUID.randomUUID() + "\"}"))
                    .andExpect(status().isBadRequest());
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @MethodSource("endpoints")
        void content_type_sai_tra_415(String path, String field) throws Exception {
            mvc.perform(ok(put(BASE + "/" + UUID.randomUUID() + "/" + path)).contentType("text/plain")
                            .content("{\"" + field + "\":\"" + UUID.randomUUID() + "\"}"))
                    .andExpect(status().isUnsupportedMediaType());
        }

        @Test
        void gan_sai_role_tra_422() throws Exception {
            when(manageUserUseCase.linkKocProfile(any(), any()))
                    .thenThrow(new DomainRuleViolationException("koc_profile_id is only allowed for role koc"));
            mvc.perform(ok(put(BASE + "/" + UUID.randomUUID() + "/koc-profile")).contentType(JSON)
                            .content("{\"kocProfileId\":\"" + UUID.randomUUID() + "\"}"))
                    .andExpect(status().isUnprocessableEntity())
                    .andExpect(jsonPath("$.detail").value("koc_profile_id is only allowed for role koc"));
        }

        @Test
        void user_khong_ton_tai_tra_404() throws Exception {
            when(manageUserUseCase.linkBusinessProfile(any(), any())).thenThrow(new UserNotFoundException("not found"));
            mvc.perform(ok(put(BASE + "/" + UUID.randomUUID() + "/business-profile")).contentType(JSON)
                            .content("{\"businessProfileId\":\"" + UUID.randomUUID() + "\"}"))
                    .andExpect(status().isNotFound());
        }
    }

    @Nested
    class Jwks {

        @Test
        void public_khong_can_token_va_khong_lo_private_key() throws Exception {
            mvc.perform(get("/.well-known/jwks.json"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.keys.length()").value(1))
                    .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                    .andExpect(jsonPath("$.keys[0].kid").value("test-key"))
                    .andExpect(jsonPath("$.keys[0].n").exists())
                    .andExpect(jsonPath("$.keys[0].e").exists())
                    .andExpect(jsonPath("$.keys[0].d").doesNotExist())
                    .andExpect(jsonPath("$.keys[0].p").doesNotExist())
                    .andExpect(jsonPath("$.keys[0].q").doesNotExist());
        }

        @Test
        void post_tra_405() throws Exception {
            mvc.perform(post("/.well-known/jwks.json")).andExpect(status().isMethodNotAllowed());
        }
    }
}
