import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/** Two public routes by name, and the rest denied rather than permitted. */
@Configuration
final class ScopedChain {
    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
                .antMatchers("/health").permitAll()
                .antMatchers("/login").permitAll()
                .anyRequest().denyAll());
        return http.build();
    }
}
