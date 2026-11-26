package com.coreflows.identity.infra.security;

import com.coreflows.identity.core.application.port.out.TokenIssuerPort;
import com.coreflows.identity.core.application.port.out.TokenClaims;
import com.coreflows.identity.core.domain.model.User;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;

/**
 * Phát access token RS256. Các service khác verify qua {@code /.well-known/jwks.json}.
 * Claims: sub = user id, role, status (lúc phát token), business_profile_id (tenant boundary — BR-8.3,
 * chỉ có với role business), koc_profile_id (chỉ có với role koc).
 */
@Component
public class JwtTokenIssuerAdapter implements TokenIssuerPort {

    private final JwtEncoder jwtEncoder;
    private final JwtProperties jwtProps;
    private final Clock clock;

    public JwtTokenIssuerAdapter(JwtEncoder jwtEncoder, JwtProperties jwtProps, Clock clock) {
        this.jwtEncoder = jwtEncoder;
        this.jwtProps = jwtProps;
        this.clock = clock;
    }

    @Override
    public IssuedToken issue(User user) {
        Instant now = clock.instant();
        Instant expiresAt = now.plus(jwtProps.ttl());
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .issuer(jwtProps.issuer())
                .subject(user.getId().toString())
                .issuedAt(now)
                .expiresAt(expiresAt)
                .claim(TokenClaims.EMAIL, user.getEmail())
                .claim(TokenClaims.ROLE, user.getRole().code())
                .claim(TokenClaims.STATUS, user.getStatus().code());
        if (user.getBusinessProfileId() != null) {
            claims.claim(TokenClaims.BUSINESS_PROFILE_ID, user.getBusinessProfileId().toString());
        }
        if (user.getKocProfileId() != null) {
            claims.claim(TokenClaims.KOC_PROFILE_ID, user.getKocProfileId().toString());
        }
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(jwtProps.keyId()).build();
        String token = jwtEncoder.encode(JwtEncoderParameters.from(header, claims.build())).getTokenValue();
        return new IssuedToken(token, "Bearer", expiresAt);
    }
}
