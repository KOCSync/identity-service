package com.coreflows.identity.core.application.port.out;

import com.coreflows.identity.core.application.port.in.GetUserQuery.UserSearchCriteria;
import com.coreflows.identity.core.application.port.in.PageQuery;
import com.coreflows.identity.core.application.port.in.PageResult;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;

import java.util.Optional;
import java.util.UUID;

public interface UserRepositoryPort {

    Optional<User> findById(UUID id);

    Optional<User> findByEmail(String normalizedEmail);

    Optional<User> findByBusinessProfileId(UUID businessProfileId);

    Optional<User> findByKocProfileId(UUID kocProfileId);

    boolean existsByEmail(String normalizedEmail);

    boolean existsByRole(UserRole role);

    PageResult<User> search(UserSearchCriteria criteria, PageQuery page);

    User save(User user);
}
