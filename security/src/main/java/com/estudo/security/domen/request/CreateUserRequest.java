package com.estudo.security.domen.request;

import com.estudo.security.domen.enums.RoleName;

public record CreateUserRequest(
        String email,
        String password,
        RoleName role
) {
}
