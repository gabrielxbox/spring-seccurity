package com.estudo.security.usecase;

public interface UserDetailsService {

    UserDetails loadUserByUsername(String username);
}
