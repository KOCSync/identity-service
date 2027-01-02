package com.coreflows.identity.api.web;

import com.coreflows.identity.api.web.support.TestJwt;
import com.coreflows.identity.api.web.support.WebSliceTestBase;
import com.coreflows.identity.core.application.port.in.AuthenticateUseCase.AuthenticateCommand;
import com.coreflows.identity.core.application.port.in.RegisterUserUseCase.RegisterUserCommand;
import com.coreflows.identity.core.application.port.out.TokenIssuerPort.IssuedToken;
import com.coreflows.identity.core.domain.exception.AccountLockedException;
import com.coreflows.identity.core.domain.exception.DomainRuleViolationException;
import com.coreflows.identity.core.domain.exception.EmailAlreadyUsedException;
import com.coreflows.identity.core.domain.exception.InvalidCredentialsException;
import com.coreflows.identity.core.domain.exception.OperationNotPermittedException;
import com.coreflows.identity.core.domain.exception.UserNotFoundException;
import com.coreflows.identity.core.domain.model.UserRole;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** POST /api/v1/auth/register, /login, /refresh — dữ liệu request đầu vào. */
class AuthControllerRequestTest extends WebSliceTestBase {

    private static final String REGISTER = "/api/v1/auth/register";
    private static final String LOGIN = "/api/v1/auth/login";
    private static final String REFRESH = "/api/v1/auth/refresh";
    private static final String GOOD_PASSWORD = "Str0ng-pass";

    private static String registerBody(String email, String password, String role) {
        return "{\"email\":" + q(email) + ",\"password\":" + q(password) + ",\"role\":" + q(role) + "}";
    }

    static String q(String s) {
        return s == null ? "null" : "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    /** Email hợp lệ theo @Email (local <= 64, nhãn domain <= 63) có tổng độ dài đúng bằng length. */
    static String emailOfLength(int length) {
        String local = repeat('a', 64);
        int domainLength = length - local.length() - 1;
        StringBuilder domain = new StringBuilder();
        char label = 'b';
        while (domain.length() < domainLength) {
            if (!domain.isEmpty()) {
                domain.append('.');
            }
            int remaining = domainLength - domain.length();
            domain.append(repeat(label++, Math.min(63, remaining)));
        }
        String email = local + "@" + domain;
        assertThat(email).hasSize(length);
        return email;
    }

    @Nested
    class Register {

        @Test
        void happy_koc_tra_201_va_user_khong_co_password() throws Exception {
            when(registerUserUseCase.register(any())).thenReturn(user(UserRole.KOC));

            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody("koc@example.com", GOOD_PASSWORD, "KOC")))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.id").exists())
                    .andExpect(jsonPath("$.email").value("koc@example.com"))
                    .andExpect(jsonPath("$.role").value("KOC"))
                    .andExpect(jsonPath("$.status").value("ACTIVE"))
                    .andExpect(jsonPath("$.password").doesNotExist())
                    .andExpect(jsonPath("$.passwordHash").doesNotExist());

            ArgumentCaptor<RegisterUserCommand> cmd = ArgumentCaptor.forClass(RegisterUserCommand.class);
            verify(registerUserUseCase).register(cmd.capture());
            assertThat(cmd.getValue()).isEqualTo(new RegisterUserCommand("koc@example.com", GOOD_PASSWORD, UserRole.KOC));
        }

        @ParameterizedTest
        @ValueSource(strings = {"BUSINESS", "KOC", "koc", "Business"})
        void role_khong_phan_biet_hoa_thuong(String role) throws Exception {
            when(registerUserUseCase.register(any())).thenReturn(user(UserRole.KOC));
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody("a@example.com", GOOD_PASSWORD, role)))
                    .andExpect(status().isCreated());
        }

        @Test
        void khong_can_token() throws Exception {
            when(registerUserUseCase.register(any())).thenReturn(user(UserRole.BUSINESS));
            mvc.perform(post(REGISTER).contentType(JSON)
                            .content(registerBody("b@example.com", GOOD_PASSWORD, "BUSINESS")))
                    .andExpect(status().isCreated());
        }

        // ---- Thiếu dữ liệu ----

        @Test
        void body_rong_tra_400_liet_ke_du_3_field() throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON).content("{}"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.detail").value("Validation failed"))
                    .andExpect(jsonPath("$.errors.email").exists())
                    .andExpect(jsonPath("$.errors.password").exists())
                    .andExpect(jsonPath("$.errors.role").exists());
            verifyNoInteractions(registerUserUseCase);
        }

        @Test
        void khong_co_body_tra_400() throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON)).andExpect(status().isBadRequest());
            verifyNoInteractions(registerUserUseCase);
        }

        static Stream<Arguments> thieuField() {
            return Stream.of(
                    Arguments.of("{\"password\":\"Str0ng-pass\",\"role\":\"KOC\"}", "email"),
                    Arguments.of("{\"email\":\"a@example.com\",\"role\":\"KOC\"}", "password"),
                    Arguments.of("{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\"}", "role"),
                    Arguments.of(registerBody(null, GOOD_PASSWORD, "KOC"), "email"),
                    Arguments.of(registerBody("a@example.com", null, "KOC"), "password"),
                    Arguments.of(registerBody("a@example.com", GOOD_PASSWORD, null), "role"),
                    Arguments.of(registerBody("", GOOD_PASSWORD, "KOC"), "email"),
                    Arguments.of(registerBody("   ", GOOD_PASSWORD, "KOC"), "email"),
                    Arguments.of(registerBody("a@example.com", "", "KOC"), "password"),
                    Arguments.of(registerBody("a@example.com", "        ", "KOC"), "password"),
                    Arguments.of("{\"email\":\"a@example.com\",\"password\":\"\\t\\t\\t\\t\\n\\n\\n\\n\",\"role\":\"KOC\"}", "password"));
        }

        @ParameterizedTest
        @MethodSource("thieuField")
        void thieu_null_rong_hoac_toan_khoang_trang_tra_400(String body, String field) throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON).content(body))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors." + field).exists());
            verifyNoInteractions(registerUserUseCase);
        }

        // ---- Sai format ----

        @ParameterizedTest
        @ValueSource(strings = {"plainaddress", "@example.com", "user@", "user@@example.com",
                "user name@example.com", "user@exa mple.com", "user@example..com", "user.example.com"})
        void email_sai_dinh_dang_tra_400(String email) throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody(email, GOOD_PASSWORD, "KOC")))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors.email").exists());
            verifyNoInteractions(registerUserUseCase);
        }

        @ParameterizedTest
        @ValueSource(strings = {"ADMINISTRATOR", "super", "", "  ", "K O C"})
        void role_khong_ton_tai_tra_400(String role) throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody("a@example.com", GOOD_PASSWORD, role)))
                    .andExpect(status().isBadRequest());
            verifyNoInteractions(registerUserUseCase);
        }

        @ParameterizedTest
        @ValueSource(strings = {
                "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":\"KOC\"",   // thiếu }
                "{email:a@example.com}",
                "not json",
                "[]",
                "\"a@example.com\"",
                "{\"email\":{\"v\":1},\"password\":\"Str0ng-pass\",\"role\":\"KOC\"}",
                "{\"email\":[\"a@example.com\"],\"password\":\"Str0ng-pass\",\"role\":\"KOC\"}",
                "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":[\"KOC\"]}",
                "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":99}",
                "{\"email\":123,\"password\":\"Str0ng-pass\",\"role\":\"KOC\"}",
                "{\"email\":\"a@example.com\",\"password\":true,\"role\":\"KOC\"}",
                "{\"email\":\"a@example.com\",\"password\":[\"Str0ng-pass\"],\"role\":\"KOC\"}"})
        void json_hong_hoac_sai_kieu_tra_400(String body) throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON).content(body)).andExpect(status().isBadRequest());
            verifyNoInteractions(registerUserUseCase);
        }

        @ParameterizedTest
        @ValueSource(strings = {"0", "3"})
        void role_dang_so_phai_bi_tu_choi(String ordinal) throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON)
                            .content("{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":" + ordinal + "}"))
                    .andExpect(status().isBadRequest());
            verifyNoInteractions(registerUserUseCase);
        }

        /** Số/boolean vào field String không còn bị tự đổi thành chuỗi (StrictJsonMvcConfig). */
        @ParameterizedTest
        @ValueSource(strings = {"12345678", "123456789012", "12345678.5", "true", "false"})
        void password_sai_kieu_phai_bi_tu_choi(String raw) throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON)
                            .content("{\"email\":\"a@example.com\",\"password\":" + raw + ",\"role\":\"KOC\"}"))
                    .andExpect(status().isBadRequest());
            verifyNoInteractions(registerUserUseCase);
        }

        @Test
        void content_type_khong_phai_json_tra_415() throws Exception {
            mvc.perform(post(REGISTER).contentType("text/plain")
                            .content(registerBody("a@example.com", GOOD_PASSWORD, "KOC")))
                    .andExpect(status().isUnsupportedMediaType());
            verifyNoInteractions(registerUserUseCase);
        }

        @Test
        void field_la_bi_bo_qua() throws Exception {
            when(registerUserUseCase.register(any())).thenReturn(user(UserRole.KOC));
            mvc.perform(post(REGISTER).contentType(JSON).content(
                            "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":\"KOC\",\"status\":\"BANNED\",\"id\":\"x\"}"))
                    .andExpect(status().isCreated());
        }

        @Test
        void get_khong_co_token_tra_401() throws Exception {
            // Chỉ POST /register được permitAll; method khác rơi vào anyRequest().authenticated().
            mvc.perform(get(REGISTER)).andExpect(status().isUnauthorized());
        }

        // ---- Biên ----

        @ParameterizedTest
        @ValueSource(ints = {8, 9, 71, 72})
        void password_trong_khoang_8_72_tra_201(int length) throws Exception {
            when(registerUserUseCase.register(any())).thenReturn(user(UserRole.KOC));
            mvc.perform(post(REGISTER).contentType(JSON)
                            .content(registerBody("a@example.com", repeat('p', length), "KOC")))
                    .andExpect(status().isCreated());
        }

        @ParameterizedTest
        @ValueSource(ints = {1, 7, 73, 200, 10_000})
        void password_ngoai_khoang_tra_400(int length) throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON)
                            .content(registerBody("a@example.com", repeat('p', length), "KOC")))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors.password").exists());
            verifyNoInteractions(registerUserUseCase);
        }

        @Test
        void email_255_ky_tu_tra_201() throws Exception {
            when(registerUserUseCase.register(any())).thenReturn(user(UserRole.KOC));
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody(emailOfLength(255), GOOD_PASSWORD, "KOC")))
                    .andExpect(status().isCreated());
        }

        @Test
        void email_256_ky_tu_tra_400() throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody(emailOfLength(256), GOOD_PASSWORD, "KOC")))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors.email").exists());
            verifyNoInteractions(registerUserUseCase);
        }

        @Test
        void phan_local_email_qua_64_ky_tu_tra_400() throws Exception {
            mvc.perform(post(REGISTER).contentType(JSON)
                            .content(registerBody(repeat('a', 65) + "@example.com", GOOD_PASSWORD, "KOC")))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors.email").exists());
        }

        @Test
        void password_unicode_va_ky_tu_dac_biet_duoc_chuyen_nguyen_van() throws Exception {
            when(registerUserUseCase.register(any())).thenReturn(user(UserRole.KOC));
            String password = "Mật-khẩu \"đặc\" \\ biệt 😀";
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody("a@example.com", password, "KOC")))
                    .andExpect(status().isCreated());
            ArgumentCaptor<RegisterUserCommand> cmd = ArgumentCaptor.forClass(RegisterUserCommand.class);
            verify(registerUserUseCase).register(cmd.capture());
            assertThat(cmd.getValue().rawPassword()).isEqualTo(password);
        }

        // ---- Lỗi nghiệp vụ -> status ----

        @Test
        void role_admin_tu_dang_ky_tra_403() throws Exception {
            when(registerUserUseCase.register(any()))
                    .thenThrow(new OperationNotPermittedException("Role admin cannot self-register"));
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody("a@example.com", GOOD_PASSWORD, "ADMIN")))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.detail").value("Role admin cannot self-register"));
        }

        @Test
        void email_da_dung_tra_409() throws Exception {
            when(registerUserUseCase.register(any())).thenThrow(new EmailAlreadyUsedException("a@example.com"));
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody("a@example.com", GOOD_PASSWORD, "KOC")))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.detail").value("Email already registered: a@example.com"));
        }

        @Test
        void vi_pham_chinh_sach_mat_khau_tra_422() throws Exception {
            when(registerUserUseCase.register(any()))
                    .thenThrow(new DomainRuleViolationException("Password length must be between 8 and 72"));
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody("a@example.com", GOOD_PASSWORD, "KOC")))
                    .andExpect(status().isUnprocessableEntity());
        }

        @Test
        void illegal_argument_tu_tang_duoi_tra_400() throws Exception {
            // vd BCrypt từ chối mật khẩu > 72 byte (72 ký tự tiếng Việt có dấu vượt 72 byte).
            when(registerUserUseCase.register(any()))
                    .thenThrow(new IllegalArgumentException("password cannot be more than 72 bytes"));
            mvc.perform(post(REGISTER).contentType(JSON).content(registerBody("a@example.com", repeat('ệ', 72), "KOC")))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.detail").value("password cannot be more than 72 bytes"));
        }
    }

    @Nested
    class Login {

        private static final String BODY = "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\"}";

        @Test
        void happy_tra_200_token() throws Exception {
            Instant exp = Instant.parse("2026-06-01T01:00:00Z");
            when(authenticateUseCase.authenticate(any())).thenReturn(new IssuedToken("jwt-value", "Bearer", exp));

            mvc.perform(post(LOGIN).contentType(JSON).content(BODY))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").value("jwt-value"))
                    .andExpect(jsonPath("$.tokenType").value("Bearer"))
                    .andExpect(jsonPath("$.expiresAt").value("2026-06-01T01:00:00Z"));
            verify(authenticateUseCase).authenticate(new AuthenticateCommand("a@example.com", "Str0ng-pass"));
        }

        @Test
        void login_khong_gioi_han_do_dai_password_van_chuyen_xuong_use_case() throws Exception {
            // LoginRequest không có @Size: mật khẩu ngắn/dài vẫn đi tới use case (sai thì 401).
            when(authenticateUseCase.authenticate(any())).thenThrow(new InvalidCredentialsException());
            mvc.perform(post(LOGIN).contentType(JSON)
                            .content("{\"email\":\"a@example.com\",\"password\":\"" + repeat('x', 5000) + "\"}"))
                    .andExpect(status().isUnauthorized());
            mvc.perform(post(LOGIN).contentType(JSON).content("{\"email\":\"a@example.com\",\"password\":\"x\"}"))
                    .andExpect(status().isUnauthorized());
        }

        static Stream<Arguments> thieuField() {
            return Stream.of(
                    Arguments.of("{}", "email"),
                    Arguments.of("{}", "password"),
                    Arguments.of("{\"password\":\"Str0ng-pass\"}", "email"),
                    Arguments.of("{\"email\":\"a@example.com\"}", "password"),
                    Arguments.of("{\"email\":null,\"password\":\"Str0ng-pass\"}", "email"),
                    Arguments.of("{\"email\":\"a@example.com\",\"password\":null}", "password"),
                    Arguments.of("{\"email\":\"\",\"password\":\"Str0ng-pass\"}", "email"),
                    Arguments.of("{\"email\":\"a@example.com\",\"password\":\"\"}", "password"),
                    Arguments.of("{\"email\":\"a@example.com\",\"password\":\"   \"}", "password"),
                    Arguments.of("{\"email\":\"not-an-email\",\"password\":\"Str0ng-pass\"}", "email"));
        }

        @ParameterizedTest
        @MethodSource("thieuField")
        void thieu_rong_hoac_sai_email_tra_400(String body, String field) throws Exception {
            mvc.perform(post(LOGIN).contentType(JSON).content(body))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors." + field).exists());
            verifyNoInteractions(authenticateUseCase);
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "{", "null", "[]", "{\"email\":[],\"password\":\"x\"}", "{\"email\":{},\"password\":\"x\"}"})
        void json_hong_hoac_sai_kieu_tra_400(String body) throws Exception {
            mvc.perform(post(LOGIN).contentType(JSON).content(body)).andExpect(status().isBadRequest());
            verifyNoInteractions(authenticateUseCase);
        }

        @ParameterizedTest
        @ValueSource(strings = {
                "{\"email\":\"a@example.com\",\"password\":12345678}",
                "{\"email\":\"a@example.com\",\"password\":1234.5678}",
                "{\"email\":\"a@example.com\",\"password\":true}",
                "{\"email\":12345678,\"password\":\"Str0ng-pass\"}"})
        void so_hoac_boolean_vao_field_chuoi_tra_400(String body) throws Exception {
            mvc.perform(post(LOGIN).contentType(JSON).content(body))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.status").value(400))
                    .andExpect(jsonPath("$.detail").value(
                            "Không đọc được request body — kiểm tra định dạng JSON và kiểu dữ liệu từng field"));
            verifyNoInteractions(authenticateUseCase);
        }

        @Test
        void mat_khau_toan_chu_so_dang_chuoi_van_duoc_nhan() throws Exception {
            when(authenticateUseCase.authenticate(any()))
                    .thenReturn(new IssuedToken("t", "Bearer", NOW));
            mvc.perform(post(LOGIN).contentType(JSON)
                            .content("{\"email\":\"a@example.com\",\"password\":\"12345678\"}"))
                    .andExpect(status().isOk());
        }

        @Test
        void sai_mat_khau_tra_401() throws Exception {
            when(authenticateUseCase.authenticate(any())).thenThrow(new InvalidCredentialsException());
            mvc.perform(post(LOGIN).contentType(JSON).content(BODY))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.detail").value("Invalid email or password"));
        }

        @Test
        void tai_khoan_bi_khoa_tra_403() throws Exception {
            when(authenticateUseCase.authenticate(any())).thenThrow(new AccountLockedException());
            mvc.perform(post(LOGIN).contentType(JSON).content(BODY))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.detail").value("Account is locked"));
        }

        @Test
        void token_hong_gui_kem_login_bi_401_du_endpoint_permitAll() throws Exception {
            // Hành vi hiện tại của Spring Security: header Authorization: Bearer <hỏng> bị chặn ở filter
            // trước cả permitAll. Client phải bỏ token cũ khi gọi /login.
            mvc.perform(post(LOGIN).contentType(JSON).content(BODY).header("Authorization", "Bearer garbage"))
                    .andExpect(status().isUnauthorized());
            verify(authenticateUseCase, never()).authenticate(any());
        }
    }

    @Nested
    class Refresh {

        @Test
        void happy_tra_200_va_dung_sub_cua_token() throws Exception {
            UUID userId = UUID.randomUUID();
            when(authenticateUseCase.refresh(userId))
                    .thenReturn(new IssuedToken("new-jwt", "Bearer", Instant.parse("2026-06-01T01:00:00Z")));
            mvc.perform(post(REFRESH).header("Authorization", TestJwt.bearer(userId, "business")))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").value("new-jwt"))
                    .andExpect(jsonPath("$.tokenType").value("Bearer"));
            verify(authenticateUseCase).refresh(userId);
        }

        @Test
        void body_bat_ky_bi_bo_qua() throws Exception {
            UUID userId = UUID.randomUUID();
            when(authenticateUseCase.refresh(userId)).thenReturn(new IssuedToken("t", "Bearer", Instant.now()));
            mvc.perform(post(REFRESH).header("Authorization", TestJwt.bearer(userId, "koc"))
                            .contentType(JSON).content("{\"userId\":\"" + UUID.randomUUID() + "\"}"))
                    .andExpect(status().isOk());
            verify(authenticateUseCase).refresh(userId);
        }

        @Test
        void khong_token_tra_401() throws Exception {
            mvc.perform(post(REFRESH)).andExpect(status().isUnauthorized());
            verifyNoInteractions(authenticateUseCase);
        }

        @Test
        void tai_khoan_khong_con_active_tra_403() throws Exception {
            UUID userId = UUID.randomUUID();
            when(authenticateUseCase.refresh(userId)).thenThrow(new AccountLockedException());
            mvc.perform(post(REFRESH).header("Authorization", TestJwt.bearer(userId, "koc")))
                    .andExpect(status().isForbidden());
        }

        @Test
        void user_da_bi_xoa_tra_404() throws Exception {
            UUID userId = UUID.randomUUID();
            when(authenticateUseCase.refresh(userId)).thenThrow(new UserNotFoundException(userId));
            mvc.perform(post(REFRESH).header("Authorization", TestJwt.bearer(userId, "koc")))
                    .andExpect(status().isNotFound());
        }
    }
}
