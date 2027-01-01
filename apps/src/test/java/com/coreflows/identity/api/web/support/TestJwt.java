package com.coreflows.identity.api.web.support;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;

import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Khoá RSA sinh ngay trong test (không đọc khoá thật) + helper phát token cho các biến thể:
 * hợp lệ, hết hạn, sai chữ ký, sai issuer, thiếu sub, alg=none...
 */
public final class TestJwt {

    public static final String ISSUER = "identity-service-test";
    /** Giá trị giả chỉ dùng cho unit test, không phải secret thật. */
    public static final String INTERNAL_HEADER_VALUE = "unit-test-only-internal-value-0001";

    public static final RSAKey KEY = generate("test-key");
    /** Khoá lạ — ký token giả mạo (sai chữ ký). */
    public static final RSAKey FOREIGN_KEY = generate("test-key");

    private TestJwt() {
    }

    public static String token(UUID subject, String role) {
        return build(KEY, c -> c.subject(subject.toString()).claim("role", role));
    }

    public static String bearer(UUID subject, String role) {
        return "Bearer " + token(subject, role);
    }

    public static String bearer(String role) {
        return bearer(UUID.randomUUID(), role);
    }

    /** Token ký bằng khoá test, claim mặc định hợp lệ (iss, iat, exp +1h); customizer ghi đè tuỳ ý. */
    public static String build(RSAKey key, Consumer<JWTClaimsSet.Builder> customizer) {
        Instant now = Instant.now();
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(3600)));
        customizer.accept(claims);
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                    claims.build());
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String build(Consumer<JWTClaimsSet.Builder> customizer) {
        return build(KEY, customizer);
    }

    /** Token không ký (alg=none) — phải bị từ chối. */
    public static String unsigned(UUID subject, String role) {
        Instant now = Instant.now();
        return new PlainJWT(new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(subject.toString())
                .claim("role", role)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(3600)))
                .build()).serialize();
    }

    private static RSAKey generate(String keyId) {
        try {
            return new RSAKeyGenerator(2048).keyID(keyId).keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}
