package com.coreflows.identity.api.web.support;

import com.coreflows.identity.api.security.SecurityConfig;
import com.coreflows.identity.core.application.port.in.AuthenticateUseCase;
import com.coreflows.identity.core.application.port.in.GetUserQuery;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase;
import com.coreflows.identity.core.application.port.in.RegisterUserUseCase;
import com.coreflows.identity.core.domain.model.AuditInfo;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.UUID;

/**
 * Slice web (controller + GlobalExceptionHandler + SecurityConfig thật), use case mock bằng Mockito.
 * JwtDecoder dựng giống JwtKeyConfig (chữ ký RSA + issuer + thời hạn) nhưng dùng khoá sinh trong test.
 */
@WebMvcTest
@Import({SecurityConfig.class, WebSliceTestBase.TestJwtConfig.class})
@TestPropertySource(properties = {
        "identity.internal.secret=" + TestJwt.INTERNAL_HEADER_VALUE,
        "app.internal.secret=" + TestJwt.INTERNAL_HEADER_VALUE,
        "identity.jwt.issuer=" + TestJwt.ISSUER
})
public abstract class WebSliceTestBase {

    protected static final String JSON = "application/json";
    protected static final String INTERNAL_HEADER = "X-Internal-Secret";
    protected static final Instant NOW = Instant.parse("2026-06-01T00:00:00Z");

    @Autowired
    protected MockMvc mvc;

    @MockitoBean
    protected RegisterUserUseCase registerUserUseCase;
    @MockitoBean
    protected AuthenticateUseCase authenticateUseCase;
    @MockitoBean
    protected ManageUserUseCase manageUserUseCase;
    @MockitoBean
    protected GetUserQuery getUserQuery;

    protected static User user(UserRole role) {
        return user(UUID.randomUUID(), role, UserStatus.ACTIVE);
    }

    protected static User user(UUID id, UserRole role, UserStatus status) {
        UUID businessProfileId = role == UserRole.BUSINESS ? UUID.randomUUID() : null;
        UUID kocProfileId = role == UserRole.KOC ? UUID.randomUUID() : null;
        return User.restore(id, role.code() + "@example.com", "$2a$12$hash", role, businessProfileId,
                kocProfileId, status, new AuditInfo(NOW, null, NOW, null));
    }

    /** Chuỗi lặp n lần ký tự c. */
    protected static String repeat(char c, int n) {
        return String.valueOf(c).repeat(n);
    }

    @TestConfiguration
    static class TestJwtConfig {

        @Bean
        JwtDecoder jwtDecoder() throws JOSEException {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(TestJwt.KEY.toRSAPublicKey()).build();
            decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(TestJwt.ISSUER));
            return decoder;
        }

        @Bean
        JWKSet publicJwkSet() {
            return new JWKSet(TestJwt.KEY.toPublicJWK());
        }
    }
}
