package com.coreflows.identity.infra.persistence;

import com.coreflows.identity.core.application.port.in.GetUserQuery.UserSearchCriteria;
import com.coreflows.identity.core.application.port.in.PageQuery;
import com.coreflows.identity.core.application.port.in.PageResult;
import com.coreflows.identity.core.application.port.out.UserRepositoryPort;
import com.coreflows.identity.core.domain.exception.EmailAlreadyUsedException;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

@Component
@Transactional(readOnly = true)
public class UserPersistenceAdapter implements UserRepositoryPort {

    private final UserJpaRepository repository;

    public UserPersistenceAdapter(UserJpaRepository repository) {
        this.repository = repository;
    }

    @Override
    public Optional<User> findById(UUID id) {
        return repository.findById(id).map(UserPersistenceAdapter::toDomain);
    }

    @Override
    public Optional<User> findByEmail(String normalizedEmail) {
        return repository.findByEmail(normalizedEmail).map(UserPersistenceAdapter::toDomain);
    }

    @Override
    public Optional<User> findByBusinessProfileId(UUID businessProfileId) {
        return repository.findByBusinessProfileId(businessProfileId).map(UserPersistenceAdapter::toDomain);
    }

    @Override
    public Optional<User> findByKocProfileId(UUID kocProfileId) {
        return repository.findByKocProfileId(kocProfileId).map(UserPersistenceAdapter::toDomain);
    }

    @Override
    public boolean existsByEmail(String normalizedEmail) {
        return repository.existsByEmail(normalizedEmail);
    }

    @Override
    public boolean existsByRole(UserRole role) {
        return repository.existsByRole(role.code());
    }

    @Override
    public PageResult<User> search(UserSearchCriteria criteria, PageQuery page) {
        Specification<UserJpaEntity> spec = (root, query, cb) -> cb.conjunction();
        if (criteria.role() != null) {
            spec = spec.and((root, query, cb) -> cb.equal(root.get("role"), criteria.role().code()));
        }
        if (criteria.status() != null) {
            spec = spec.and((root, query, cb) -> cb.equal(root.get("status"), criteria.status().code()));
        }
        if (criteria.businessProfileId() != null) {
            spec = spec.and((root, query, cb) -> cb.equal(root.get("businessProfileId"), criteria.businessProfileId()));
        }
        Page<UserJpaEntity> result = repository.findAll(spec,
                PageRequest.of(page.page(), page.size(), Sort.by(Sort.Direction.DESC, "createdAt")));
        return new PageResult<>(result.map(UserPersistenceAdapter::toDomain).getContent(),
                page.page(), page.size(), result.getTotalElements());
    }

    @Override
    @Transactional
    public User save(User user) {
        try {
            return toDomain(repository.saveAndFlush(toEntity(user)));
        } catch (DataIntegrityViolationException e) {
            // race giữa existsByEmail và insert — unique constraint uk_users_email chặn lại
            if (e.getMessage() != null && e.getMessage().contains("uk_users_email")) {
                throw new EmailAlreadyUsedException(user.getEmail());
            }
            throw e;
        }
    }

    private static UserJpaEntity toEntity(User user) {
        return new UserJpaEntity(user.getId(), user.getEmail(), user.getPasswordHash(), user.getRole().code(),
                user.getBusinessProfileId(), user.getKocProfileId(), user.getStatus().code(), user.getAudit());
    }

    private static User toDomain(UserJpaEntity e) {
        return User.restore(e.getId(), e.getEmail(), e.getPasswordHash(), UserRole.fromCode(e.getRole()),
                e.getBusinessProfileId(), e.getKocProfileId(), UserStatus.fromCode(e.getStatus()), e.toAuditInfo());
    }
}
