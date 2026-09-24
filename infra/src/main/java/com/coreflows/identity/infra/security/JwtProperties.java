package com.coreflows.identity.infra.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@ConfigurationProperties(prefix = "identity.jwt")
public record JwtProperties(String issuer, Duration ttl, String keyId, String privateKey, String publicKey) {
}
