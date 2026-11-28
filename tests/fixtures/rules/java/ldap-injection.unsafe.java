package directory;

import javax.naming.directory.DirContext;
import javax.servlet.http.HttpServletRequest;

public class Lookup {
    public static Object find(DirContext context, HttpServletRequest request) throws Exception {
        String user = request.getParameter("user");
        String filter = "(uid=" + user + ")";
        return context.search("ou=people,dc=example,dc=com", filter, null).next();
    }
}
