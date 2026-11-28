import javax.servlet.http.HttpServletRequest;

public class CommandInjectionSafe {
    public void ping(HttpServletRequest request) throws Exception {
        String name = request.getParameter("host");
        if (!"gateway".equals(name)) {
            return;
        }
        new ProcessBuilder("ping", "-c", "1", "10.0.0.1").start();
    }
}
