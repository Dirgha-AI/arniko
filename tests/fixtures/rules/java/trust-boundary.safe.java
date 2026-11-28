package web;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

public class Preferences {
    public static void apply(HttpServletRequest request) {
        String requested = request.getParameter("role");
        String role = "editor".equals(requested) ? "editor" : "reader";
        HttpSession session = request.getSession(true);
        session.setAttribute("role", role);
    }
}
