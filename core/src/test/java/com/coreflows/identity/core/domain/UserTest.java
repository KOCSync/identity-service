package com.coreflows.identity.core.domain;

import com.coreflows.identity.core.domain.exception.DomainRuleViolationException;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UserTest {

    @Test
    void registerNormalizesEmailAndStartsActive() {
        User user = User.register("  Foo@Example.COM ", "hash", UserRole.KOC, Instant.now());

        assertThat(user.getEmail()).isEqualTo("foo@example.com");
        assertThat(user.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(user.getBusinessProfileId()).isNull();
    }

    @Test
    void onlyBusinessCanLinkBusinessProfile() {
        User koc = User.register("koc@example.com", "hash", UserRole.KOC, Instant.now());

        assertThatThrownBy(() -> koc.linkBusinessProfile(UUID.randomUUID()))
                .isInstanceOf(DomainRuleViolationException.class);
    }

    @Test
    void leavingBusinessRoleClearsTenant() {
        User user = User.register("biz@example.com", "hash", UserRole.BUSINESS, Instant.now());
        user.linkBusinessProfile(UUID.randomUUID());

        user.changeRole(UserRole.KOC);

        assertThat(user.getBusinessProfileId()).isNull();
    }

    @Test
    void onlyKocCanLinkKocProfileAndLeavingKocClearsIt() {
        User business = User.register("biz@example.com", "hash", UserRole.BUSINESS, Instant.now());
        assertThatThrownBy(() -> business.linkKocProfile(UUID.randomUUID()))
                .isInstanceOf(DomainRuleViolationException.class);

        User koc = User.register("koc@example.com", "hash", UserRole.KOC, Instant.now());
        koc.linkKocProfile(UUID.randomUUID());
        koc.changeRole(UserRole.BUSINESS);

        assertThat(koc.getKocProfileId()).isNull();
    }

    @Test
    void bannedIsFinal() {
        User user = User.register("a@example.com", "hash", UserRole.KOC, Instant.now());

        user.changeStatus(UserStatus.BANNED);

        assertThat(user.isActive()).isFalse();
        assertThatThrownBy(user::activate).isInstanceOf(DomainRuleViolationException.class);
    }

    @Test
    void lockAndActivate() {
        User user = User.register("a@example.com", "hash", UserRole.KOC, Instant.now());

        user.lock();
        assertThat(user.isActive()).isFalse();

        user.activate();
        assertThat(user.isActive()).isTrue();
    }
}
