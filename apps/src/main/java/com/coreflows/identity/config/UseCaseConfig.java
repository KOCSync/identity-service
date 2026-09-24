package com.coreflows.identity.config;

import com.coreflows.identity.core.application.port.out.PasswordHasherPort;
import com.coreflows.identity.core.application.port.out.TokenIssuerPort;
import com.coreflows.identity.core.application.port.out.UserRepositoryPort;
import com.coreflows.identity.core.application.service.AuthService;
import com.coreflows.identity.core.application.service.UserManagementService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/**
 * Wiring cho application layer — lớp service không phụ thuộc Spring nên được khai báo bean ở đây.
 */
@Configuration
public class UseCaseConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    AuthService authService(UserRepositoryPort userRepository, PasswordHasherPort passwordHasher,
                            TokenIssuerPort tokenIssuer, Clock clock) {
        return new AuthService(userRepository, passwordHasher, tokenIssuer, clock);
    }

    @Bean
    UserManagementService userManagementService(UserRepositoryPort userRepository,
                                                PasswordHasherPort passwordHasher, Clock clock) {
        return new UserManagementService(userRepository, passwordHasher, clock);
    }
}
