package com.coreflows.identity.core.application.service;

import com.coreflows.identity.core.application.port.in.AuthenticateUseCase;
import com.coreflows.identity.core.application.port.in.RegisterUserUseCase;
import com.coreflows.identity.core.application.port.out.PasswordHasherPort;
import com.coreflows.identity.core.application.port.out.TokenIssuerPort;
import com.coreflows.identity.core.application.port.out.TokenIssuerPort.IssuedToken;
import com.coreflows.identity.core.application.port.out.UserRepositoryPort;
import com.coreflows.identity.core.domain.exception.AccountLockedException;
import com.coreflows.identity.core.domain.exception.EmailAlreadyUsedException;
import com.coreflows.identity.core.domain.exception.InvalidCredentialsException;
import com.coreflows.identity.core.domain.exception.OperationNotPermittedException;
import com.coreflows.identity.core.domain.model.User;

import java.time.Clock;
import java.util.Optional;

public class AuthService implements RegisterUserUseCase, AuthenticateUseCase {

    private final UserRepositoryPort userRepository;
    private final PasswordHasherPort passwordHasher;
    private final TokenIssuerPort tokenIssuer;
    private final Clock clock;
    /** Hash giả để thời gian phản hồi không lộ việc email có tồn tại hay không. */
    private final String dummyHash;

    public AuthService(UserRepositoryPort userRepository, PasswordHasherPort passwordHasher,
                       TokenIssuerPort tokenIssuer, Clock clock) {
        this.userRepository = userRepository;
        this.passwordHasher = passwordHasher;
        this.tokenIssuer = tokenIssuer;
        this.clock = clock;
        this.dummyHash = passwordHasher.hash("dummy-password-for-timing");
    }

    @Override
    public User register(RegisterUserCommand command) {
        if (!command.role().isSelfRegistrable()) {
            throw new OperationNotPermittedException("Role " + command.role().code() + " cannot self-register");
        }
        PasswordPolicy.validate(command.rawPassword());
        String email = User.normalizeEmail(command.email());
        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyUsedException(email);
        }
        User user = User.register(email, passwordHasher.hash(command.rawPassword()), command.role(), clock.instant());
        return userRepository.save(user);
    }

    @Override
    public IssuedToken refresh(java.util.UUID userId) {
        User user = userRepository.findById(userId).orElseThrow(InvalidCredentialsException::new);
        if (!user.isActive()) {
            throw new AccountLockedException();
        }
        return tokenIssuer.issue(user);
    }

    @Override
    public IssuedToken authenticate(AuthenticateCommand command) {
        Optional<User> found = userRepository.findByEmail(User.normalizeEmail(command.email()));
        if (found.isEmpty()) {
            passwordHasher.matches(command.rawPassword(), dummyHash);
            throw new InvalidCredentialsException();
        }
        User user = found.get();
        if (!passwordHasher.matches(command.rawPassword(), user.getPasswordHash())) {
            throw new InvalidCredentialsException();
        }
        if (!user.isActive()) {
            throw new AccountLockedException();
        }
        return tokenIssuer.issue(user);
    }
}
