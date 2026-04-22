package com.estudo.security.domen.request;

public record LoginUserRequest (
        String email,
        String password
) {
}