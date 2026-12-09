# Java / Kotlin (Spring Boot, Jakarta EE, Android backends)

## Sink grep
`Runtime.exec|ProcessBuilder|ObjectInputStream|readObject|XMLDecoder|XStream|Yaml\(\)\.load|Class\.forName|ScriptEngine|SpEL|ExpressionParser|@Query\(.*\+|createQuery\(.*\+|createNativeQuery|Statement\b|executeQuery\(.*\+|JdbcTemplate.*\+|DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|URL\(|openConnection|RestTemplate|WebClient|HttpClient|MessageDigest\.getInstance\("(MD5|SHA-?1)"|new Random\(|TrustManager|HostnameVerifier|setHostnameVerifier|@CrossOrigin|permitAll|csrf\(\)\.disable|ignoringAntMatchers|@PreAuthorize|hasRole|Files\.(read|write|copy)|new File\(|getResource|ZipEntry|log\.(info|debug).*password`
## Patterns
- **Deserialisation RCE**: Java native serialization, Jackson `enableDefaultTyping`/`@JsonTypeInfo(use=CLASS)`, XStream w/o allowlist, SnakeYAML default constructor → use `SafeConstructor`, `ObjectInputFilter`, JSON with typed DTOs.
- **Spring**: `csrf().disable()` on cookie auth, `permitAll()` ordering (first match wins), `antMatchers` vs MVC path-matching/trailing-slash gaps, missing method security (`@EnableMethodSecurity`), Actuator endpoints exposed (`management.endpoints.web.exposure.include=*`, `/env`, `/heapdump`), Spring4Shell-class data binding → bind to DTOs/`@InitBinder` disallowed fields, mass assignment via entity binding, SpEL injection, `@RequestParam` into `@Query` concatenation, open redirects via `redirect:`, H2 console enabled, Swagger exposed, `server.error.include-stacktrace`.
- **XXE**: set `XMLConstants.FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl`, no external entities/DTD for every factory.
- **Log4Shell class**: JNDI lookups → ensure Log4j ≥ patched, `log4j2.formatMsgNoLookups`, avoid logging untrusted with `${}`.
- **JNDI/LDAP/RMI**, **JDBC URL injection**, **SSRF via URL/HttpClient**, **path traversal via `getResource`/`ZipEntry` (zip-slip)**.
- **Crypto**: `Cipher.getInstance("AES")` (defaults to ECB!), CBC without MAC, `java.util.Random`, custom `TrustManager`, `HostnameVerifier` returning true, hard-coded keys.
- Kotlin: `!!` null-bypasses, string templates in SQL, coroutines/`runBlocking` DoS, Ktor auth plugin ordering.
## Tools
`semgrep --config p/java --config p/kotlin --config p/spring` · `spotbugs + find-sec-bugs` · `CodeQL (java-kotlin)` · `OWASP dependency-check` / `osv-scanner` · `gradle dependencyCheckAnalyze` · `detekt` (Kotlin) · `jdeps`/`jdeprscan`.
