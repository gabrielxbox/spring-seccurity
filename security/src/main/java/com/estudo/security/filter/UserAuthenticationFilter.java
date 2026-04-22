package com.estudo.security.filter;

import com.estudo.security.config.SecurityConfiguration;
import com.estudo.security.config.jwt.JwtTokenService;
import com.estudo.security.domen.entety.User;
import com.estudo.security.domen.repository.UserRepository;
import com.estudo.security.usecase.impl.UserDetailsImpl;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Arrays;

@Component
@RequiredArgsConstructor
public class UserAuthenticationFilter extends OncePerRequestFilter {

    private final JwtTokenService jwtTokenService; // Service que definimos anteriormente

    private final UserRepository userRepository; // Repository que definimos anteriormente

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        if (requiresAuthentication(request)) {
            String token = recoverToken(request); // Recupera o token do cabeçalho Authorization da requisição
            if (token != null) {
                try {
                    String subject = jwtTokenService.getSubjectFromToken(token); // Obtém o assunto (neste caso, o nome de usuário) do token
                     userRepository.findByEmail(subject).ifPresent(user -> {
                        UserDetailsImpl userDetails = new UserDetailsImpl(user); // Cria um UserDetails com o usuário encontrado
                        // Cria um objeto de autenticação do Spring Security
                        Authentication authentication =
                                new UsernamePasswordAuthenticationToken(
                                        userDetails,
                                        null,
                                        userDetails.getAuthorities()
                                );

                         SecurityContextHolder.getContext().setAuthentication(authentication);

                    }); // Busca o usuário pelo email (que é o assunto do token)

                } catch (Exception e) {
                    // Token inválido ou usuário não encontrado
                    SecurityContextHolder.clearContext();
                }
            }
        }
        filterChain.doFilter(request, response); // Continua o processamento da requisição
    }

    // Recupera o token do cabeçalho Authorization da requisição
    private String recoverToken(HttpServletRequest request) {
        String authorizationHeader = request.getHeader("Authorization");
        if (authorizationHeader != null && authorizationHeader.startsWith("Bearer ")) {
            return authorizationHeader.substring(7);
        }
        return null;
    }

    // Verifica se o endpoint requer autenticação antes de processar a requisição
    private boolean requiresAuthentication(HttpServletRequest request) {
        String requestURI = request.getRequestURI();
        // Usa startsWith para evitar problemas com query params ou caminhos dinâmicos
        return !Arrays.stream(SecurityConfiguration.ENDPOINTS_WITH_AUTHENTICATION_NOT_REQUIRED)
                .noneMatch(requestURI::startsWith);
    }
}
