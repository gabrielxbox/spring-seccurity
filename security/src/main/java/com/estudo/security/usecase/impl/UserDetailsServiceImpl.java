package com.estudo.security.usecase.impl;

import com.estudo.security.domen.entety.User;
import com.estudo.security.domen.repository.UserRepository;
import com.estudo.security.usecase.UserDetails;
import com.estudo.security.usecase.UserDetailsService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@RequiredArgsConstructor
@Service
public class UserDetailsServiceImpl implements UserDetailsService {

    @Autowired
    private UserRepository userRepository;

    /**
     * Carrega os detalhes de um usuário com base no nome de usuário (nesse caso, o e-mail).
     *
     * <p>Esse método é chamado automaticamente pelo Spring Security durante o processo
     * de autenticação. Ele busca o usuário no repositório e retorna um objeto que
     * implementa {@link UserDetails}, contendo informações como login, senha e permissões.</p>
     *
     * @param username o e-mail do usuário que está tentando autenticar
     * @return um objeto {@link UserDetails} com as informações do usuário
     * @throws UsernameNotFoundException se o usuário não for encontrado no repositório
     */
    @Override
    public UserDetails loadUserByUsername(String username) {
        User user = userRepository
                .findByEmail(username)
                .orElseThrow(() -> new RuntimeException(username));
        return new UserDetailsImpl(user);
    }
}
