package com.coreflows.identity.infra.security;

import com.coreflows.identity.core.application.port.in.AuthenticateUseCase.AuthenticateCommand;
import com.coreflows.identity.core.application.port.out.PasswordHasherPort;
import com.coreflows.identity.core.application.port.out.TokenClaims;
import com.coreflows.identity.core.application.port.out.UserRepositoryPort;
import com.coreflows.identity.core.application.service.AuthService;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Claim koc_profile_id ở mọi đường cấp token của identity (đăng nhập mật khẩu và refresh) — dùng issuer,
 * encoder và decoder thật. Cả 2 đường đều đọc lại user từ DB rồi gọi {@link JwtTokenIssuerAdapter#issue},
 * nên KOC đã gắn hồ sơ luôn có claim; KOC chưa tạo hồ sơ thì không có (chưa có koc_id để ghi).
 */
class KocProfileClaimTest {

    private static final String PASSWORD = "Str0ng-pass";
    private static final String ISSUER = "identity-test";

    private final Map<UUID, User> users = new HashMap<>();
    private AuthService auth;
    private JwtDecoder decoder;

    @BeforeEach
    void setUp() throws Exception {
        Clock clock = Clock.fixed(Instant.now(), ZoneOffset.UTC);
        JwtProperties props = new JwtProperties(ISSUER, Duration.ofHours(1), "k1", null, null);
        JwtKeyConfig keys = new JwtKeyConfig();
        RSAKey key = keys.jwtSigningKey(props);
        decoder = keys.jwtDecoder(key, props);
        JwtTokenIssuerAdapter issuer = new JwtTokenIssuerAdapter(keys.jwtEncoder(key), props, clock);

        UserRepositoryPort repo = mock(UserRepositoryPort.class);
        when(repo.findById(any())).thenAnswer(inv -> Optional.ofNullable(users.get(inv.<UUID>getArgument(0))));
        when(repo.findByEmail(anyString())).thenAnswer(inv -> users.values().stream()
                .filter(u -> u.getEmail().equals(inv.getArgument(0))).findFirst());
        PasswordHasherPort hasher = mock(PasswordHasherPort.class);
        when(hasher.hash(anyString())).thenAnswer(inv -> "h:" + inv.getArgument(0));
        when(hasher.matches(anyString(), anyString()))
                .thenAnswer(inv -> ("h:" + inv.getArgument(0)).equals(inv.getArgument(1)));
        auth = new AuthService(repo, hasher, issuer, clock);
    }

    private User save(String email, UserRole role) {
        User u = User.register(email, "h:" + PASSWORD, role, Instant.now());
        users.put(u.getId(), u);
        return u;
    }

    private Jwt login(String email) {
        return decoder.decode(auth.authenticate(new AuthenticateCommand(email, PASSWORD)).accessToken());
    }

    private Jwt refresh(UUID userId) {
        return decoder.decode(auth.refresh(userId).accessToken());
    }

    @Test
    void koc_chua_tao_ho_so_khong_co_claim_o_ca_login_va_refresh() {
        User koc = save("koc@example.com", UserRole.KOC);

        Jwt byLogin = login("koc@example.com");
        assertThat(byLogin.getClaimAsString(TokenClaims.ROLE)).isEqualTo("koc");
        assertThat(byLogin.hasClaim(TokenClaims.KOC_PROFILE_ID)).isFalse();
        assertThat(refresh(koc.getId()).hasClaim(TokenClaims.KOC_PROFILE_ID)).isFalse();
    }

    @Test
    void sau_khi_gan_ho_so_refresh_va_login_deu_co_claim() {
        User koc = save("koc@example.com", UserRole.KOC);
        Jwt before = login("koc@example.com");
        assertThat(before.hasClaim(TokenClaims.KOC_PROFILE_ID)).isFalse();

        // koc-service tạo hồ sơ → PUT /internal/users/{id}/koc-profile
        UUID kocProfileId = UUID.randomUUID();
        koc.linkKocProfile(kocProfileId);

        // Token cũ không tự có claim; FE/mobile gọi /auth/refresh ngay sau khi tạo hồ sơ.
        assertThat(refresh(koc.getId()).getClaimAsString(TokenClaims.KOC_PROFILE_ID))
                .isEqualTo(kocProfileId.toString());
        assertThat(login("koc@example.com").getClaimAsString(TokenClaims.KOC_PROFILE_ID))
                .isEqualTo(kocProfileId.toString());
        assertThat(login("koc@example.com").hasClaim(TokenClaims.BUSINESS_PROFILE_ID)).isFalse();
    }

    @Test
    void gan_lai_ho_so_khac_thi_token_moi_mang_id_moi() {
        User koc = save("koc@example.com", UserRole.KOC);
        koc.linkKocProfile(UUID.randomUUID());
        UUID second = UUID.randomUUID();
        koc.linkKocProfile(second);

        assertThat(refresh(koc.getId()).getClaimAsString(TokenClaims.KOC_PROFILE_ID)).isEqualTo(second.toString());
    }

    @Test
    void doi_role_khoi_koc_thi_mat_claim() {
        User koc = save("koc@example.com", UserRole.KOC);
        koc.linkKocProfile(UUID.randomUUID());
        koc.changeRole(UserRole.MODERATOR);

        Jwt jwt = refresh(koc.getId());
        assertThat(jwt.getClaimAsString(TokenClaims.ROLE)).isEqualTo("moderator");
        assertThat(jwt.hasClaim(TokenClaims.KOC_PROFILE_ID)).isFalse();
    }

    @Test
    void business_khong_bao_gio_co_claim_koc() {
        User biz = save("biz@example.com", UserRole.BUSINESS);
        UUID bp = UUID.randomUUID();
        biz.linkBusinessProfile(bp);

        Jwt jwt = login("biz@example.com");
        assertThat(jwt.getClaimAsString(TokenClaims.BUSINESS_PROFILE_ID)).isEqualTo(bp.toString());
        assertThat(jwt.hasClaim(TokenClaims.KOC_PROFILE_ID)).isFalse();
    }
}
