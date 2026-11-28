package web;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;

public class Session {
    public static Cookie sessionCookie(HttpServletRequest request) {
        String tenant = request.getParameter("tenant");
        Cookie cookie = new Cookie("tenant", tenant);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        return cookie;
    }
}
