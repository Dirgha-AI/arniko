package web;

import javax.servlet.http.Cookie;

public class Session {
    // The cookie carries a handle this service issued, never a value the client
    private static String handleFor(String tenant) {
        return java.util.UUID.nameUUIDFromBytes(tenant.getBytes()).toString();
    }

    public static Cookie sessionCookie(String tenant) {
        Cookie cookie = new Cookie("tenant", handleFor(tenant));
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        return cookie;
    }
}
