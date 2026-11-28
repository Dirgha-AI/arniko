package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import javax.naming.directory.DirContext;

public class Directory extends HttpServlet {
    private DirContext context;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String uid = request.getParameter("uid");
        context.search("ou=users,ou=system", "(&(objectclass=person)(uid={0}))", new Object[] { uid });
    }
}
