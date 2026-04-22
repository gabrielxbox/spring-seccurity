package com.estudo.security.exception.handler;

import com.auth0.jwt.exceptions.JWTCreationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

@ControllerAdvice
public class CotrollerExceptionHandler {

    @ExceptionHandler(RuntimeException.class)
    public ResponseEntity<String> handleRuntime(RuntimeException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body("Usuário não encontrado: " + ex.getMessage());
    }


    @ExceptionHandler(JWTCreationException.class)
    public ResponseEntity<String> handleRuntime(JWTCreationException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body("Erro ao gerar token." + ex.getMessage());
    }
}
