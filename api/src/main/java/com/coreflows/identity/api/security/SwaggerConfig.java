package com.coreflows.identity.api.security;

import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI 3.0 — Swagger UI tại /swagger-ui.html, định nghĩa scheme BearerAuth (JWT).
 */
@Configuration
@SecurityScheme(name = "BearerAuth", type = SecuritySchemeType.HTTP, scheme = "bearer", bearerFormat = "JWT")
public class SwaggerConfig {

    @Bean
    public OpenAPI customOpenAPI() {
        return new OpenAPI()
                .info(new Info().title("Identity Service API Documentation")
                        .version("v1.0.0")
                        .description("Auth, user, JWKS (CoreFlows identity-service)"))
                .addSecurityItem(new SecurityRequirement().addList("BearerAuth"));
    }
}
