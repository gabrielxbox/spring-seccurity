package com.estudo.security.usecase;

import com.estudo.security.domen.request.CreateUserRequest;
import com.estudo.security.domen.request.LoginUserRequest;
import com.estudo.security.domen.response.RecoveryJwtTokenResponse;

public interface UserService {

    RecoveryJwtTokenResponse authenticateUser(LoginUserRequest loginUserDto);

    void createUser(CreateUserRequest createUserDto);

}
