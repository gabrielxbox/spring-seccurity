# 🚀 Spring Boot + Java 21 + Spring Security + JWT

Projeto completo de autenticação e autorização utilizando **Spring Boot 4**, **Java 21**, **Spring Security** e **JWT**.

---

## 🔐 1. Geração e validação do Token JWT

### Classe: `JwtTokenService`

```java
public String generateToken(UserDetailsImpl user) {
    Algorithm algorithm = Algorithm.HMAC256(SECRET_KEY);

    return JWT.create()
            .withIssuer(ISSUER)
            .withIssuedAt(creationDate())
            .withExpiresAt(expirationDate())
            .withSubject(user.getUsername())
            .sign(algorithm);
}