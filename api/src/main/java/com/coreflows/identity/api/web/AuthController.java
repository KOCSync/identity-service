package com.coreflows.identity.api.web;

import com.coreflows.identity.api.web.dto.AuthDtos.LoginRequest;
import com.coreflows.identity.api.web.dto.AuthDtos.RegisterRequest;
import com.coreflows.identity.api.web.dto.AuthDtos.TokenResponse;
import com.coreflows.identity.api.web.dto.UserDtos.UserResponse;
import com.coreflows.identity.core.application.port.in.AuthenticateUseCase;
import com.coreflows.identity.core.application.port.in.AuthenticateUseCase.AuthenticateCommand;
import com.coreflows.identity.core.application.port.in.RegisterUserUseCase;
import com.coreflows.identity.core.application.port.in.RegisterUserUseCase.RegisterUserCommand;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final RegisterUserUseCase registerUserUseCase;
    private final AuthenticateUseCase authenticateUseCase;

    public AuthController(RegisterUserUseCase registerUserUseCase, AuthenticateUseCase authenticateUseCase) {
        this.registerUserUseCase = registerUserUseCase;
        this.authenticateUseCase = authenticateUseCase;
    }

    /** Tự đăng ký — chỉ role business/koc. */
    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public UserResponse register(@Valid @RequestBody RegisterRequest request) {
        return UserResponse.from(registerUserUseCase.register(
                new RegisterUserCommand(request.email(), request.password(), request.role())));
    }

    /** Token mới với claim hiện tại (sau khi tạo hồ sơ công ty / KOC). Cần JWT còn hạn. */
    @PostMapping("/refresh")
    public TokenResponse refresh(@AuthenticationPrincipal Jwt jwt) {
        return TokenResponse.from(authenticateUseCase.refresh(UUID.fromString(jwt.getSubject())));
    }

    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody LoginRequest request) {
        return TokenResponse.from(authenticateUseCase.authenticate(
                new AuthenticateCommand(request.email(), request.password())));
    }
}
