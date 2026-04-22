package com.estudo.security.domen.request;

import com.estudo.security.domen.entety.Role;

import java.util.List;

public record RecoveryUserRequest(
        Long id,
        String email,
        List<Role> roles

) {
}
