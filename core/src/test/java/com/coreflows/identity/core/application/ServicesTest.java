package com.coreflows.identity.core.application;

import com.coreflows.identity.core.application.port.in.Actor;
import com.coreflows.identity.core.application.port.in.AuthenticateUseCase.AuthenticateCommand;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase.CreateUserCommand;
import com.coreflows.identity.core.application.port.in.RegisterUserUseCase.RegisterUserCommand;
import com.coreflows.identity.core.application.port.out.PasswordHasherPort;
import com.coreflows.identity.core.application.port.out.TokenIssuerPort;
import com.coreflows.identity.core.application.service.AuthService;
import com.coreflows.identity.core.application.service.UserManagementService;
import com.coreflows.identity.core.domain.exception.AccountLockedException;
import com.coreflows.identity.core.domain.exception.DomainRuleViolationException;
import com.coreflows.identity.core.domain.exception.EmailAlreadyUsedException;
import com.coreflows.identity.core.domain.exception.InvalidCredentialsException;
import com.coreflows.identity.core.domain.exception.OperationNotPermittedException;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ServicesTest {

    private static final String PASSWORD = "S3cret-pass";

    private final Clock clock = Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
    private final PasswordHasherPort hasher = new PasswordHasherPort() {
        @Override
        public String hash(String raw) {
            return "h:" + raw;
        }

        @Override
        public boolean matches(String raw, String hash) {
            return ("h:" + raw).equals(hash);
        }
    };
    private final TokenIssuerPort tokenIssuer =
            user -> new TokenIssuerPort.IssuedToken("token-" + user.getId(), "Bearer", clock.instant());

    private InMemoryUserRepository repository;
    private AuthService authService;
    private UserManagementService userService;

    @BeforeEach
    void setUp() {
        repository = new InMemoryUserRepository();
        authService = new AuthService(repository, hasher, tokenIssuer, clock);
        userService = new UserManagementService(repository, hasher, clock);
    }

    @Test
    void registerBusinessThenLogin() {
        User user = authService.register(new RegisterUserCommand("Biz@Example.com", PASSWORD, UserRole.BUSINESS));

        var token = authService.authenticate(new AuthenticateCommand("biz@example.com", PASSWORD));

        assertThat(token.accessToken()).isEqualTo("token-" + user.getId());
    }

    @Test
    void cannotSelfRegisterAsAdmin() {
        assertThatThrownBy(() -> authService.register(new RegisterUserCommand("a@x.com", PASSWORD, UserRole.ADMIN)))
                .isInstanceOf(OperationNotPermittedException.class);
    }

    @Test
    void duplicateEmailRejected() {
        authService.register(new RegisterUserCommand("a@x.com", PASSWORD, UserRole.KOC));

        assertThatThrownBy(() -> authService.register(new RegisterUserCommand("A@X.com", PASSWORD, UserRole.KOC)))
                .isInstanceOf(EmailAlreadyUsedException.class);
    }

    @Test
    void wrongPasswordRejected() {
        authService.register(new RegisterUserCommand("a@x.com", PASSWORD, UserRole.KOC));

        assertThatThrownBy(() -> authService.authenticate(new AuthenticateCommand("a@x.com", "wrong-pass")))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThatThrownBy(() -> authService.authenticate(new AuthenticateCommand("none@x.com", PASSWORD)))
                .isInstanceOf(InvalidCredentialsException.class);
    }

    @Test
    void refreshAfterLinkingProfileKeepsUserAndRejectsLocked() {
        User admin = userService.createUser(new CreateUserCommand("admin@x.com", PASSWORD, UserRole.ADMIN, null));
        User koc = authService.register(new RegisterUserCommand("koc2@x.com", PASSWORD, UserRole.KOC));
        UUID kocProfileId = UUID.randomUUID();

        userService.linkKocProfile(koc.getId(), kocProfileId);
        var token = authService.refresh(koc.getId());

        assertThat(token.accessToken()).isEqualTo("token-" + koc.getId());
        assertThat(repository.findById(koc.getId()).orElseThrow().getKocProfileId()).isEqualTo(kocProfileId);

        userService.changeStatus(new Actor(admin.getId(), UserRole.ADMIN), koc.getId(), UserStatus.LOCKED);
        assertThatThrownBy(() -> authService.refresh(koc.getId())).isInstanceOf(AccountLockedException.class);
        assertThatThrownBy(() -> authService.refresh(UUID.randomUUID()))
                .isInstanceOf(InvalidCredentialsException.class);
    }

    @Test
    void lockedAccountCannotLogin() {
        User admin = userService.createUser(new CreateUserCommand("admin@x.com", PASSWORD, UserRole.ADMIN, null));
        User koc = authService.register(new RegisterUserCommand("koc@x.com", PASSWORD, UserRole.KOC));

        userService.changeStatus(new Actor(admin.getId(), UserRole.ADMIN), koc.getId(), UserStatus.LOCKED);

        assertThatThrownBy(() -> authService.authenticate(new AuthenticateCommand("koc@x.com", PASSWORD)))
                .isInstanceOf(AccountLockedException.class);
    }

    /** BANNED là trạng thái cuối — không đăng nhập lại được, không mở lại được. */
    @Test
    void bannedAccountCannotLoginNorReactivate() {
        User admin = userService.createUser(new CreateUserCommand("admin@x.com", PASSWORD, UserRole.ADMIN, null));
        User biz = authService.register(new RegisterUserCommand("biz@x.com", PASSWORD, UserRole.BUSINESS));
        Actor boss = new Actor(admin.getId(), UserRole.ADMIN);

        userService.changeStatus(boss, biz.getId(), UserStatus.BANNED);

        assertThatThrownBy(() -> authService.authenticate(new AuthenticateCommand("biz@x.com", PASSWORD)))
                .isInstanceOf(AccountLockedException.class);
        assertThatThrownBy(() -> userService.changeStatus(boss, biz.getId(), UserStatus.ACTIVE))
                .isInstanceOf(DomainRuleViolationException.class);
    }

    @Test
    void moderatorCanLockKocButNotAdmin() {
        User admin = userService.createUser(new CreateUserCommand("admin@x.com", PASSWORD, UserRole.ADMIN, null));
        User mod = userService.createUser(new CreateUserCommand("mod@x.com", PASSWORD, UserRole.MODERATOR, null));
        User koc = authService.register(new RegisterUserCommand("koc@x.com", PASSWORD, UserRole.KOC));
        Actor moderator = new Actor(mod.getId(), UserRole.MODERATOR);

        assertThat(userService.changeStatus(moderator, koc.getId(), UserStatus.LOCKED).getStatus())
                .isEqualTo(UserStatus.LOCKED);
        assertThatThrownBy(() -> userService.changeStatus(moderator, admin.getId(), UserStatus.LOCKED))
                .isInstanceOf(OperationNotPermittedException.class);
    }

    @Test
    void cannotLockSelf() {
        User admin = userService.createUser(new CreateUserCommand("admin@x.com", PASSWORD, UserRole.ADMIN, null));

        assertThatThrownBy(() -> userService.changeStatus(
                new Actor(admin.getId(), UserRole.ADMIN), admin.getId(), UserStatus.LOCKED))
                .isInstanceOf(OperationNotPermittedException.class);
    }
}
