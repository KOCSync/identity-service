package com.coreflows.identity.infra.persistence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.util.Optional;
import java.util.UUID;

interface UserJpaRepository extends JpaRepository<UserJpaEntity, UUID>, JpaSpecificationExecutor<UserJpaEntity> {

    Optional<UserJpaEntity> findByEmail(String email);

    Optional<UserJpaEntity> findByBusinessProfileId(UUID businessProfileId);

    Optional<UserJpaEntity> findByKocProfileId(UUID kocProfileId);

    boolean existsByEmail(String email);

    boolean existsByRole(String role);
}
