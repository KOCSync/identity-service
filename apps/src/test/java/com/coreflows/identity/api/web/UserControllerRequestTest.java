package com.coreflows.identity.api.web;

import com.coreflows.identity.api.web.support.TestJwt;
import com.coreflows.identity.api.web.support.WebSliceTestBase;
import com.coreflows.identity.core.application.port.in.Actor;
import com.coreflows.identity.core.application.port.in.GetUserQuery.UserSearchCriteria;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase.CreateUserCommand;
import com.coreflows.identity.core.application.port.in.PageQuery;
import com.coreflows.identity.core.application.port.in.PageResult;
import com.coreflows.identity.core.domain.exception.DomainRuleViolationException;
import com.coreflows.identity.core.domain.exception.EmailAlreadyUsedException;
import com.coreflows.identity.core.domain.exception.InvalidCredentialsException;
import com.coreflows.identity.core.domain.exception.OperationNotPermittedException;
import com.coreflows.identity.core.domain.exception.UserNotFoundException;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** /api/v1/users/** — dữ liệu request đầu vào + phân quyền theo role trong JWT. */
class UserControllerRequestTest extends WebSliceTestBase {

    private static final String USERS = "/api/v1/users";
    private static final String BAD_UUIDS_CSV = "not-a-uuid, 123, 00000000-0000-0000-0000, zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz";

    private static MockHttpServletRequestBuilder as(MockHttpServletRequestBuilder req, String role) {
        return req.header("Authorization", TestJwt.bearer(role));
    }

    @Nested
    class Me {

        @Test
        void happy_tra_user_theo_sub() throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenReturn(user(id, UserRole.KOC, UserStatus.ACTIVE));
            mvc.perform(get(USERS + "/me").header("Authorization", TestJwt.bearer(id, "koc")))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(id.toString()))
                    .andExpect(jsonPath("$.role").value("KOC"))
                    .andExpect(jsonPath("$.kocProfileId").exists())
                    .andExpect(jsonPath("$.createdAt").value("2026-06-01T00:00:00Z"))
                    .andExpect(jsonPath("$.passwordHash").doesNotExist());
        }

        @Test
        void khong_token_tra_401() throws Exception {
            mvc.perform(get(USERS + "/me")).andExpect(status().isUnauthorized());
        }

        @Test
        void user_khong_ton_tai_tra_404() throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenThrow(new UserNotFoundException(id));
            mvc.perform(get(USERS + "/me").header("Authorization", TestJwt.bearer(id, "koc")))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.detail").value("User not found: " + id));
        }
    }

    @Nested
    class ChangePassword {

        private static final String PATH = USERS + "/me/password";

        private static String body(String current, String next) {
            return "{\"currentPassword\":" + AuthControllerRequestTest.q(current)
                    + ",\"newPassword\":" + AuthControllerRequestTest.q(next) + "}";
        }

        @Test
        void happy_tra_204_va_dung_sub() throws Exception {
            UUID id = UUID.randomUUID();
            mvc.perform(put(PATH).header("Authorization", TestJwt.bearer(id, "koc"))
                            .contentType(JSON).content(body("Old-pass1", "New-pass1")))
                    .andExpect(status().isNoContent());
            verify(manageUserUseCase).changePassword(id, "Old-pass1", "New-pass1");
        }

        @Test
        void khong_token_tra_401() throws Exception {
            mvc.perform(put(PATH).contentType(JSON).content(body("Old-pass1", "New-pass1")))
                    .andExpect(status().isUnauthorized());
            verifyNoInteractions(manageUserUseCase);
        }

        static Stream<Arguments> invalid() {
            return Stream.of(
                    Arguments.of("{}", "currentPassword"),
                    Arguments.of("{}", "newPassword"),
                    Arguments.of("{\"newPassword\":\"New-pass1\"}", "currentPassword"),
                    Arguments.of("{\"currentPassword\":\"Old-pass1\"}", "newPassword"),
                    Arguments.of(body(null, "New-pass1"), "currentPassword"),
                    Arguments.of(body("Old-pass1", null), "newPassword"),
                    Arguments.of(body("", "New-pass1"), "currentPassword"),
                    Arguments.of(body("   ", "New-pass1"), "currentPassword"),
                    Arguments.of(body("Old-pass1", ""), "newPassword"),
                    Arguments.of(body("Old-pass1", "        "), "newPassword"),
                    Arguments.of(body("Old-pass1", repeat('n', 7)), "newPassword"),
                    Arguments.of(body("Old-pass1", repeat('n', 73)), "newPassword"),
                    Arguments.of(body("Old-pass1", repeat('n', 1000)), "newPassword"));
        }

        @ParameterizedTest
        @MethodSource("invalid")
        void thieu_rong_yeu_hoac_qua_dai_tra_400(String json, String field) throws Exception {
            mvc.perform(put(PATH).header("Authorization", TestJwt.bearer("koc")).contentType(JSON).content(json))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors." + field).exists());
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @ValueSource(ints = {8, 72})
        void mat_khau_moi_o_bien_tra_204(int length) throws Exception {
            mvc.perform(put(PATH).header("Authorization", TestJwt.bearer("koc")).contentType(JSON)
                            .content(body("x", repeat('n', length))))
                    .andExpect(status().isNoContent());
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "{", "[]", "{\"currentPassword\":[],\"newPassword\":\"New-pass1\"}",
                "{\"currentPassword\":\"a\",\"newPassword\":{}}",
                // số/boolean không còn bị tự đổi thành chuỗi
                "{\"currentPassword\":12345678,\"newPassword\":\"New-pass1\"}",
                "{\"currentPassword\":\"Old-pass1\",\"newPassword\":123456789}",
                "{\"currentPassword\":\"Old-pass1\",\"newPassword\":12345678.9}",
                "{\"currentPassword\":true,\"newPassword\":\"New-pass1\"}"})
        void json_hong_hoac_sai_kieu_tra_400(String json) throws Exception {
            mvc.perform(put(PATH).header("Authorization", TestJwt.bearer("koc")).contentType(JSON).content(json))
                    .andExpect(status().isBadRequest());
            verifyNoInteractions(manageUserUseCase);
        }

        @Test
        void sai_mat_khau_hien_tai_tra_401() throws Exception {
            when(manageUserUseCase.changePassword(any(), anyString(), anyString()))
                    .thenThrow(new InvalidCredentialsException());
            mvc.perform(put(PATH).header("Authorization", TestJwt.bearer("koc")).contentType(JSON)
                            .content(body("Wrong-pass", "New-pass1")))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.detail").value("Invalid email or password"));
        }

        @Test
        void vi_pham_chinh_sach_mat_khau_tra_422() throws Exception {
            when(manageUserUseCase.changePassword(any(), anyString(), anyString()))
                    .thenThrow(new DomainRuleViolationException("Password must not be blank"));
            mvc.perform(put(PATH).header("Authorization", TestJwt.bearer("koc")).contentType(JSON)
                            .content(body("Old-pass1", "New-pass1")))
                    .andExpect(status().isUnprocessableEntity());
        }
    }

    @Nested
    class Search {

        private PageResult<User> page(int page, int size) {
            return new PageResult<>(List.of(user(UserRole.KOC)), page, size, 1);
        }

        @ParameterizedTest
        @ValueSource(strings = {"admin", "moderator"})
        void admin_moderator_tra_200_mac_dinh_page0_size20(String role) throws Exception {
            when(getUserQuery.search(any(), any())).thenReturn(page(0, 20));
            mvc.perform(as(get(USERS), role))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.items.length()").value(1))
                    .andExpect(jsonPath("$.page").value(0))
                    .andExpect(jsonPath("$.size").value(20))
                    .andExpect(jsonPath("$.totalElements").value(1));
            verify(getUserQuery).search(new UserSearchCriteria(null, null, null), new PageQuery(0, 20));
        }

        @Test
        void loc_du_tham_so_duoc_chuyen_dung() throws Exception {
            UUID bp = UUID.randomUUID();
            when(getUserQuery.search(any(), any())).thenReturn(page(2, 50));
            mvc.perform(as(get(USERS), "admin").param("role", "BUSINESS").param("status", "LOCKED")
                            .param("businessProfileId", bp.toString()).param("page", "2").param("size", "50"))
                    .andExpect(status().isOk());
            verify(getUserQuery).search(new UserSearchCriteria(UserRole.BUSINESS, UserStatus.LOCKED, bp),
                    new PageQuery(2, 50));
        }

        @ParameterizedTest
        @ValueSource(strings = {"business", "koc"})
        void role_khac_tra_403(String role) throws Exception {
            mvc.perform(as(get(USERS), role)).andExpect(status().isForbidden());
            verifyNoInteractions(getUserQuery);
        }

        @Test
        void khong_token_tra_401() throws Exception {
            mvc.perform(get(USERS)).andExpect(status().isUnauthorized());
        }

        @ParameterizedTest
        @CsvSource({"1", "100"})
        void size_o_bien_tra_200(int size) throws Exception {
            when(getUserQuery.search(any(), any())).thenReturn(page(0, size));
            mvc.perform(as(get(USERS), "admin").param("size", String.valueOf(size))).andExpect(status().isOk());
        }

        @ParameterizedTest
        @CsvSource({
                "page, -1", "size, 0", "size, -5", "size, 101", "size, 100000",
                "page, abc", "size, 1.5", "page, 2147483648",
                "role, SUPERADMIN", "status, DELETED", "businessProfileId, not-a-uuid",
                "businessProfileId, 123"})
        void query_sai_hoac_ngoai_khoang_tra_400(String name, String value) throws Exception {
            mvc.perform(as(get(USERS), "admin").param(name, value)).andExpect(status().isBadRequest());
            verifyNoInteractions(getUserQuery);
        }

        @Test
        void page_rat_lon_nhung_hop_le_van_tra_200() throws Exception {
            when(getUserQuery.search(any(), any())).thenReturn(new PageResult<>(List.of(), Integer.MAX_VALUE, 20, 0));
            mvc.perform(as(get(USERS), "admin").param("page", String.valueOf(Integer.MAX_VALUE)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.items.length()").value(0));
        }

        @Test
        void enum_o_query_phan_biet_hoa_thuong() throws Exception {
            // Hành vi hiện tại: query param dùng converter mặc định (đúng tên enum), khác JSON body
            // (accept-case-insensitive-enums). role=koc -> 400.
            mvc.perform(as(get(USERS), "admin").param("role", "koc")).andExpect(status().isBadRequest());
        }
    }

    @Nested
    class GetById {

        @ParameterizedTest
        @ValueSource(strings = {"admin", "moderator"})
        void admin_moderator_tra_200(String role) throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenReturn(user(id, UserRole.BUSINESS, UserStatus.ACTIVE));
            mvc.perform(as(get(USERS + "/" + id), role))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(id.toString()))
                    .andExpect(jsonPath("$.businessProfileId").exists());
        }

        @ParameterizedTest
        @ValueSource(strings = {"business", "koc"})
        void role_khac_tra_403(String role) throws Exception {
            mvc.perform(as(get(USERS + "/" + UUID.randomUUID()), role)).andExpect(status().isForbidden());
            verifyNoInteractions(getUserQuery);
        }

        @Test
        void khong_token_tra_401() throws Exception {
            mvc.perform(get(USERS + "/" + UUID.randomUUID())).andExpect(status().isUnauthorized());
        }

        @ParameterizedTest
        @CsvSource(BAD_UUIDS_CSV)
        void uuid_sai_tra_400(String id) throws Exception {
            mvc.perform(as(get(USERS + "/" + id), "admin")).andExpect(status().isBadRequest());
            verifyNoInteractions(getUserQuery);
        }

        @Test
        void khong_tim_thay_tra_404() throws Exception {
            UUID id = UUID.randomUUID();
            when(getUserQuery.getById(id)).thenThrow(new UserNotFoundException(id));
            mvc.perform(as(get(USERS + "/" + id), "admin")).andExpect(status().isNotFound());
        }
    }

    @Nested
    class Create {

        private static String body(String email, String password, String role, String bp) {
            return "{\"email\":" + AuthControllerRequestTest.q(email) + ",\"password\":" + AuthControllerRequestTest.q(password)
                    + ",\"role\":" + AuthControllerRequestTest.q(role) + ",\"businessProfileId\":" + AuthControllerRequestTest.q(bp) + "}";
        }

        @Test
        void admin_tao_moderator_tra_201() throws Exception {
            when(manageUserUseCase.createUser(any())).thenReturn(user(UserRole.MODERATOR));
            mvc.perform(as(post(USERS), "admin").contentType(JSON).content(body("mod@example.com", "Str0ng-pass", "MODERATOR", null)))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.role").value("MODERATOR"));
            verify(manageUserUseCase).createUser(
                    new CreateUserCommand("mod@example.com", "Str0ng-pass", UserRole.MODERATOR, null));
        }

        @Test
        void admin_tao_business_kem_business_profile_id() throws Exception {
            UUID bp = UUID.randomUUID();
            when(manageUserUseCase.createUser(any())).thenReturn(user(UserRole.BUSINESS));
            mvc.perform(as(post(USERS), "admin").contentType(JSON).content(body("b@example.com", "Str0ng-pass", "business", bp.toString())))
                    .andExpect(status().isCreated());
            verify(manageUserUseCase).createUser(new CreateUserCommand("b@example.com", "Str0ng-pass", UserRole.BUSINESS, bp));
        }

        @ParameterizedTest
        @ValueSource(strings = {"moderator", "business", "koc"})
        void khong_phai_admin_tra_403(String role) throws Exception {
            mvc.perform(as(post(USERS), role).contentType(JSON).content(body("a@example.com", "Str0ng-pass", "KOC", null)))
                    .andExpect(status().isForbidden());
            verifyNoInteractions(manageUserUseCase);
        }

        @Test
        void khong_token_tra_401() throws Exception {
            mvc.perform(post(USERS).contentType(JSON).content(body("a@example.com", "Str0ng-pass", "KOC", null)))
                    .andExpect(status().isUnauthorized());
        }

        static Stream<Arguments> invalid() {
            return Stream.of(
                    Arguments.of("{}", "email"),
                    Arguments.of("{}", "password"),
                    Arguments.of("{}", "role"),
                    Arguments.of(body(null, "Str0ng-pass", "KOC", null), "email"),
                    Arguments.of(body("", "Str0ng-pass", "KOC", null), "email"),
                    Arguments.of(body("  ", "Str0ng-pass", "KOC", null), "email"),
                    Arguments.of(body("bad-email", "Str0ng-pass", "KOC", null), "email"),
                    Arguments.of(body("a@@example.com", "Str0ng-pass", "KOC", null), "email"),
                    Arguments.of(body(AuthControllerRequestTest.emailOfLength(256), "Str0ng-pass", "KOC", null), "email"),
                    Arguments.of(body("a@example.com", null, "KOC", null), "password"),
                    Arguments.of(body("a@example.com", "        ", "KOC", null), "password"),
                    Arguments.of(body("a@example.com", repeat('p', 7), "KOC", null), "password"),
                    Arguments.of(body("a@example.com", repeat('p', 73), "KOC", null), "password"),
                    Arguments.of(body("a@example.com", "Str0ng-pass", null, null), "role"));
        }

        @ParameterizedTest
        @MethodSource("invalid")
        void validation_tra_400(String json, String field) throws Exception {
            mvc.perform(as(post(USERS), "admin").contentType(JSON).content(json))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errors." + field).exists());
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @ValueSource(strings = {
                "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":\"ROOT\"}",
                "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":\"KOC\",\"businessProfileId\":\"not-a-uuid\"}",
                "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":\"KOC\",\"businessProfileId\":123}",
                "{\"email\":\"a@example.com\",\"password\":\"Str0ng-pass\",\"role\":\"KOC\",\"businessProfileId\":true}",
                "{\"email\":\"a@example.com\"", ""})
        void sai_format_tra_400(String json) throws Exception {
            mvc.perform(as(post(USERS), "admin").contentType(JSON).content(json)).andExpect(status().isBadRequest());
            verifyNoInteractions(manageUserUseCase);
        }

        @Test
        void email_da_dung_tra_409() throws Exception {
            when(manageUserUseCase.createUser(any())).thenThrow(new EmailAlreadyUsedException("a@example.com"));
            mvc.perform(as(post(USERS), "admin").contentType(JSON).content(body("a@example.com", "Str0ng-pass", "KOC", null)))
                    .andExpect(status().isConflict());
        }

        @Test
        void business_profile_cho_role_khong_phai_business_tra_422() throws Exception {
            when(manageUserUseCase.createUser(any()))
                    .thenThrow(new DomainRuleViolationException("business_profile_id is only allowed for role business"));
            mvc.perform(as(post(USERS), "admin").contentType(JSON)
                            .content(body("a@example.com", "Str0ng-pass", "KOC", UUID.randomUUID().toString())))
                    .andExpect(status().isUnprocessableEntity())
                    .andExpect(jsonPath("$.detail").value("business_profile_id is only allowed for role business"));
        }
    }

    @Nested
    class ChangeRole {

        @Test
        void admin_tra_200() throws Exception {
            UUID id = UUID.randomUUID();
            when(manageUserUseCase.changeRole(id, UserRole.MODERATOR)).thenReturn(user(id, UserRole.MODERATOR, UserStatus.ACTIVE));
            mvc.perform(as(patch(USERS + "/" + id + "/role"), "admin").contentType(JSON).content("{\"role\":\"moderator\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.role").value("MODERATOR"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"moderator", "business", "koc"})
        void khong_phai_admin_tra_403(String role) throws Exception {
            mvc.perform(as(patch(USERS + "/" + UUID.randomUUID() + "/role"), role).contentType(JSON).content("{\"role\":\"KOC\"}"))
                    .andExpect(status().isForbidden());
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @ValueSource(strings = {"{}", "{\"role\":null}", "{\"role\":\"\"}", "{\"role\":\"GOD\"}", "{\"role\":[]}", "", "{"})
        void body_sai_tra_400(String json) throws Exception {
            mvc.perform(as(patch(USERS + "/" + UUID.randomUUID() + "/role"), "admin").contentType(JSON).content(json))
                    .andExpect(status().isBadRequest());
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @CsvSource(BAD_UUIDS_CSV)
        void uuid_path_sai_tra_400(String id) throws Exception {
            mvc.perform(as(patch(USERS + "/" + id + "/role"), "admin").contentType(JSON).content("{\"role\":\"KOC\"}"))
                    .andExpect(status().isBadRequest());
        }

        @Test
        void khong_tim_thay_tra_404() throws Exception {
            UUID id = UUID.randomUUID();
            when(manageUserUseCase.changeRole(eq(id), any())).thenThrow(new UserNotFoundException(id));
            mvc.perform(as(patch(USERS + "/" + id + "/role"), "admin").contentType(JSON).content("{\"role\":\"KOC\"}"))
                    .andExpect(status().isNotFound());
        }

        @Test
        void vi_pham_luat_tra_422() throws Exception {
            when(manageUserUseCase.changeRole(any(), any())).thenThrow(new DomainRuleViolationException("rule"));
            mvc.perform(as(patch(USERS + "/" + UUID.randomUUID() + "/role"), "admin").contentType(JSON).content("{\"role\":\"KOC\"}"))
                    .andExpect(status().isUnprocessableEntity());
        }
    }

    @Nested
    class ChangeStatus {

        @ParameterizedTest
        @CsvSource({"admin, ADMIN", "moderator, MODERATOR"})
        void admin_moderator_tra_200_va_actor_lay_tu_jwt(String claim, UserRole role) throws Exception {
            UUID actorId = UUID.randomUUID();
            UUID target = UUID.randomUUID();
            when(manageUserUseCase.changeStatus(any(), eq(target), eq(UserStatus.LOCKED)))
                    .thenReturn(user(target, UserRole.KOC, UserStatus.LOCKED));
            mvc.perform(patch(USERS + "/" + target + "/status").header("Authorization", TestJwt.bearer(actorId, claim))
                            .contentType(JSON).content("{\"status\":\"locked\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("LOCKED"));
            ArgumentCaptor<Actor> actor = ArgumentCaptor.forClass(Actor.class);
            verify(manageUserUseCase).changeStatus(actor.capture(), eq(target), eq(UserStatus.LOCKED));
            assertThat(actor.getValue()).isEqualTo(new Actor(actorId, role));
        }

        @ParameterizedTest
        @ValueSource(strings = {"business", "koc"})
        void role_khac_tra_403(String role) throws Exception {
            mvc.perform(as(patch(USERS + "/" + UUID.randomUUID() + "/status"), role).contentType(JSON).content("{\"status\":\"LOCKED\"}"))
                    .andExpect(status().isForbidden());
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @ValueSource(strings = {"{}", "{\"status\":null}", "{\"status\":\"\"}", "{\"status\":\"DELETED\"}",
                "{\"status\":true}", "", "{\"status\":"})
        void body_sai_tra_400(String json) throws Exception {
            mvc.perform(as(patch(USERS + "/" + UUID.randomUUID() + "/status"), "admin").contentType(JSON).content(json))
                    .andExpect(status().isBadRequest());
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @CsvSource(BAD_UUIDS_CSV)
        void uuid_path_sai_tra_400(String id) throws Exception {
            mvc.perform(as(patch(USERS + "/" + id + "/status"), "admin").contentType(JSON).content("{\"status\":\"LOCKED\"}"))
                    .andExpect(status().isBadRequest());
        }

        @Test
        void moderator_khoa_admin_hoac_tu_khoa_minh_tra_403() throws Exception {
            when(manageUserUseCase.changeStatus(any(), any(), any()))
                    .thenThrow(new OperationNotPermittedException("Not allowed to change status of this account"));
            mvc.perform(as(patch(USERS + "/" + UUID.randomUUID() + "/status"), "moderator").contentType(JSON).content("{\"status\":\"BANNED\"}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.detail").value("Not allowed to change status of this account"));
        }

        @Test
        void mo_lai_tai_khoan_banned_tra_422() throws Exception {
            when(manageUserUseCase.changeStatus(any(), any(), any()))
                    .thenThrow(new DomainRuleViolationException("Banned account cannot be reactivated"));
            mvc.perform(as(patch(USERS + "/" + UUID.randomUUID() + "/status"), "admin").contentType(JSON).content("{\"status\":\"ACTIVE\"}"))
                    .andExpect(status().isUnprocessableEntity());
        }

        @Test
        void khong_tim_thay_tra_404() throws Exception {
            UUID id = UUID.randomUUID();
            when(manageUserUseCase.changeStatus(any(), eq(id), any())).thenThrow(new UserNotFoundException(id));
            mvc.perform(as(patch(USERS + "/" + id + "/status"), "admin").contentType(JSON).content("{\"status\":\"LOCKED\"}"))
                    .andExpect(status().isNotFound());
        }
    }

    @Nested
    class LinkProfiles {

        static Stream<Arguments> endpoints() {
            return Stream.of(Arguments.of("business-profile", "businessProfileId"),
                    Arguments.of("koc-profile", "kocProfileId"));
        }

        private void stub(String path, UUID id, UUID profileId) {
            if (path.equals("business-profile")) {
                when(manageUserUseCase.linkBusinessProfile(id, profileId)).thenReturn(user(id, UserRole.BUSINESS, UserStatus.ACTIVE));
            } else {
                when(manageUserUseCase.linkKocProfile(id, profileId)).thenReturn(user(id, UserRole.KOC, UserStatus.ACTIVE));
            }
        }

        @ParameterizedTest
        @MethodSource("endpoints")
        void admin_tra_200(String path, String field) throws Exception {
            UUID id = UUID.randomUUID();
            UUID profileId = UUID.randomUUID();
            stub(path, id, profileId);
            mvc.perform(as(put(USERS + "/" + id + "/" + path), "admin").contentType(JSON)
                            .content("{\"" + field + "\":\"" + profileId + "\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(id.toString()));
        }

        @ParameterizedTest
        @MethodSource("endpoints")
        void khong_phai_admin_tra_403(String path, String field) throws Exception {
            for (String role : List.of("moderator", "business", "koc")) {
                mvc.perform(as(put(USERS + "/" + UUID.randomUUID() + "/" + path), role).contentType(JSON)
                                .content("{\"" + field + "\":\"" + UUID.randomUUID() + "\"}"))
                        .andExpect(status().isForbidden());
            }
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @MethodSource("endpoints")
        void body_sai_tra_400(String path, String field) throws Exception {
            for (String json : List.of("{}", "{\"" + field + "\":null}", "{\"" + field + "\":\"not-a-uuid\"}",
                    "{\"" + field + "\":123}", "{\"" + field + "\":[]}", "{\"wrongField\":\"" + UUID.randomUUID() + "\"}", "")) {
                mvc.perform(as(put(USERS + "/" + UUID.randomUUID() + "/" + path), "admin").contentType(JSON).content(json))
                        .andExpect(status().isBadRequest());
            }
            verifyNoInteractions(manageUserUseCase);
        }

        @ParameterizedTest
        @MethodSource("endpoints")
        void uuid_path_sai_tra_400(String path, String field) throws Exception {
            mvc.perform(as(put(USERS + "/not-a-uuid/" + path), "admin").contentType(JSON)
                            .content("{\"" + field + "\":\"" + UUID.randomUUID() + "\"}"))
                    .andExpect(status().isBadRequest());
        }

        @Test
        void gan_business_profile_cho_user_koc_tra_422() throws Exception {
            when(manageUserUseCase.linkBusinessProfile(any(), any()))
                    .thenThrow(new DomainRuleViolationException("business_profile_id is only allowed for role business"));
            mvc.perform(as(put(USERS + "/" + UUID.randomUUID() + "/business-profile"), "admin").contentType(JSON)
                            .content("{\"businessProfileId\":\"" + UUID.randomUUID() + "\"}"))
                    .andExpect(status().isUnprocessableEntity());
        }

        @Test
        void user_khong_ton_tai_tra_404() throws Exception {
            UUID id = UUID.randomUUID();
            when(manageUserUseCase.linkKocProfile(eq(id), any())).thenThrow(new UserNotFoundException(id));
            mvc.perform(as(put(USERS + "/" + id + "/koc-profile"), "admin").contentType(JSON)
                            .content("{\"kocProfileId\":\"" + UUID.randomUUID() + "\"}"))
                    .andExpect(status().isNotFound());
        }
    }
}
