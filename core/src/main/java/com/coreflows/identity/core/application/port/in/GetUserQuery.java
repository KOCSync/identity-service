package com.coreflows.identity.core.application.port.in;

import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;

import java.util.UUID;

public interface GetUserQuery {

    User getById(UUID id);

    User getByBusinessProfileId(UUID businessProfileId);

    User getByKocProfileId(UUID kocProfileId);

    PageResult<User> search(UserSearchCriteria criteria, PageQuery page);

    record UserSearchCriteria(UserRole role, UserStatus status, UUID businessProfileId) {
    }
}
