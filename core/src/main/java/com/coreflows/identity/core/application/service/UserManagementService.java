package com.coreflows.identity.core.application.service;

import com.coreflows.identity.core.application.port.in.Actor;
import com.coreflows.identity.core.application.port.in.GetUserQuery;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase;
import com.coreflows.identity.core.application.port.in.PageQuery;
import com.coreflows.identity.core.application.port.in.PageResult;
import com.coreflows.identity.core.application.port.out.PasswordHasherPort;
import com.coreflows.identity.core.application.port.out.UserRepositoryPort;
import com.coreflows.identity.core.domain.exception.EmailAlreadyUsedException;
import com.coreflows.identity.core.domain.exception.InvalidCredentialsException;
import com.coreflows.identity.core.domain.exception.OperationNotPermittedException;
import com.coreflows.identity.core.domain.exception.UserNotFoundException;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;

import java.time.Clock;
import java.util.UUID;

public class UserManagementService implements ManageUserUseCase, GetUserQuery {

    private final UserRepositoryPort userRepository;
    private final PasswordHasherPort passwordHasher;
    private final Clock clock;

    public UserManagementService(UserRepositoryPort userRepository, PasswordHasherPort passwordHasher, Clock clock) {
        this.userRepository = userRepository;
        this.passwordHasher = passwordHasher;
        this.clock = clock;
    }

    @Override
    public User getById(UUID id) {
        return load(id);
    }

    @Override
    public PageResult<User> search(UserSearchCriteria criteria, PageQuery page) {
        return userRepository.search(criteria, page);
    }

    @Override
    public User getByBusinessProfileId(UUID businessProfileId) {
        return userRepository.findByBusinessProfileId(businessProfileId)
                .orElseThrow(() -> new UserNotFoundException("businessProfileId=" + businessProfileId.toString()));
    }

    @Override
    public User getByKocProfileId(UUID kocProfileId) {
        return userRepository.findByKocProfileId(kocProfileId)
                .orElseThrow(() -> new UserNotFoundException("kocProfileId=" + kocProfileId.toString()));
    }

    @Override
    public User createUser(CreateUserCommand command) {
        PasswordPolicy.validate(command.rawPassword());
        String email = User.normalizeEmail(command.email());
        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyUsedException(email);
        }
        User user = User.register(email, passwordHasher.hash(command.rawPassword()), command.role(), clock.instant());
        if (command.businessProfileId() != null) {
            user.linkBusinessProfile(command.businessProfileId());
        }
        return userRepository.save(user);
    }

    @Override
    public User changeRole(UUID userId, UserRole newRole) {
        User user = load(userId);
        user.changeRole(newRole);
        return userRepository.save(user);
    }

    @Override
    public User changeStatus(Actor actor, UUID userId, UserStatus newStatus) {
        if (actor.userId().equals(userId)) {
            throw new OperationNotPermittedException("Cannot change status of your own account");
        }
        User user = load(userId);
        boolean allowed = switch (actor.role()) {
            case ADMIN -> true;
            // BR-10.1: Moderator can thiệp vào Business/KOC vi phạm, không đụng admin/moderator khác
            case MODERATOR -> user.getRole() == UserRole.BUSINESS || user.getRole() == UserRole.KOC;
            default -> false;
        };
        if (!allowed) {
            throw new OperationNotPermittedException("Not allowed to change status of this account");
        }
        user.changeStatus(newStatus);
        return userRepository.save(user);
    }

    @Override
    public User linkBusinessProfile(UUID userId, UUID businessProfileId) {
        User user = load(userId);
        user.linkBusinessProfile(businessProfileId);
        return userRepository.save(user);
    }

    @Override
    public User linkKocProfile(UUID userId, UUID kocProfileId) {
        User user = load(userId);
        user.linkKocProfile(kocProfileId);
        return userRepository.save(user);
    }

    @Override
    public User changePassword(UUID userId, String currentRawPassword, String newRawPassword) {
        User user = load(userId);
        if (!passwordHasher.matches(currentRawPassword, user.getPasswordHash())) {
            throw new InvalidCredentialsException();
        }
        PasswordPolicy.validate(newRawPassword);
        user.changePasswordHash(passwordHasher.hash(newRawPassword));
        return userRepository.save(user);
    }

    private User load(UUID id) {
        return userRepository.findById(id).orElseThrow(() -> new UserNotFoundException(id));
    }
}
