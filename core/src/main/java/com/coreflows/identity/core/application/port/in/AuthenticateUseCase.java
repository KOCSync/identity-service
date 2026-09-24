package com.coreflows.identity.core.application.port.in;

import com.coreflows.identity.core.application.port.out.TokenIssuerPort.IssuedToken;

/**
 * Đăng nhập bằng email/password, phát JWT (BR-8.2).
 */
public interface AuthenticateUseCase {

    IssuedToken authenticate(AuthenticateCommand command);

    record AuthenticateCommand(String email, String rawPassword) {
    }
}
