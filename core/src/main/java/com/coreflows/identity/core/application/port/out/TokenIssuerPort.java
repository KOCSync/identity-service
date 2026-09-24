package com.coreflows.identity.core.application.port.out;

import com.coreflows.identity.core.domain.model.User;

import java.time.Instant;

public interface TokenIssuerPort {

    IssuedToken issue(User user);

    record IssuedToken(String accessToken, String tokenType, Instant expiresAt) {
    }
}
