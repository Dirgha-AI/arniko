package web;

import javax.servlet.http.HttpSession;
import javax.servlet.http.HttpServletRequest;

public class Preferences {
    public static void apply(HttpServletRequest request) {
        HttpSession session = request.getSession(true);
        session.setAttribute("role", request.getParameter("role"));
    }
}
