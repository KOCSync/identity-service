package com.coreflows.identity.core.application;

import com.coreflows.identity.core.application.port.in.GetUserQuery.UserSearchCriteria;
import com.coreflows.identity.core.application.port.in.PageQuery;
import com.coreflows.identity.core.application.port.in.PageResult;
import com.coreflows.identity.core.application.port.out.UserRepositoryPort;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

class InMemoryUserRepository implements UserRepositoryPort {

    final Map<UUID, User> users = new LinkedHashMap<>();

    @Override
    public Optional<User> findById(UUID id) {
        return Optional.ofNullable(users.get(id));
    }

    @Override
    public Optional<User> findByEmail(String normalizedEmail) {
        return users.values().stream().filter(u -> u.getEmail().equals(normalizedEmail)).findFirst();
    }

    @Override
    public Optional<User> findByBusinessProfileId(UUID businessProfileId) {
        return users.values().stream()
                .filter(u -> businessProfileId.equals(u.getBusinessProfileId()))
                .findFirst();
    }

    @Override
    public Optional<User> findByKocProfileId(UUID kocProfileId) {
        return users.values().stream()
                .filter(u -> kocProfileId.equals(u.getKocProfileId()))
                .findFirst();
    }

    @Override
    public boolean existsByEmail(String normalizedEmail) {
        return findByEmail(normalizedEmail).isPresent();
    }

    @Override
    public boolean existsByRole(UserRole role) {
        return users.values().stream().anyMatch(u -> u.getRole() == role);
    }

    @Override
    public PageResult<User> search(UserSearchCriteria criteria, PageQuery page) {
        List<User> all = users.values().stream()
                .filter(u -> criteria.role() == null || u.getRole() == criteria.role())
                .filter(u -> criteria.status() == null || u.getStatus() == criteria.status())
                .toList();
        return new PageResult<>(all, page.page(), page.size(), all.size());
    }

    @Override
    public User save(User user) {
        users.put(user.getId(), user);
        return user;
    }
}
