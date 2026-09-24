package com.coreflows.identity.api.web.dto;

import com.coreflows.identity.core.application.port.out.TokenIssuerPort.IssuedToken;
import com.coreflows.identity.core.domain.model.UserRole;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public final class AuthDtos {

    private AuthDtos() {
    }

    public record RegisterRequest(
            @NotBlank @Email @Size(max = 255) String email,
            @NotBlank @Size(min = 8, max = 72) String password,
            @NotNull UserRole role) {
    }

    public record LoginRequest(
            @NotBlank @Email String email,
            @NotBlank String password) {
    }

    public record TokenResponse(String accessToken, String tokenType, Instant expiresAt) {

        public static TokenResponse from(IssuedToken token) {
            return new TokenResponse(token.accessToken(), token.tokenType(), token.expiresAt());
        }
    }
}
