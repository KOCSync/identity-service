package com.coreflows.identity.core.application.port.in;

import com.coreflows.identity.core.application.port.out.TokenIssuerPort.IssuedToken;

/**
 * Đăng nhập bằng email/password, phát JWT (BR-8.2).
 */
public interface AuthenticateUseCase {

    IssuedToken authenticate(AuthenticateCommand command);

    /**
     * Cấp lại token cho user đang đăng nhập với claim MỚI NHẤT (vd vừa được gắn business_profile_id /
     * koc_profile_id sau khi tạo hồ sơ). Tài khoản không còn active thì từ chối.
     */
    IssuedToken refresh(java.util.UUID userId);

    record AuthenticateCommand(String email, String rawPassword) {
    }
}
