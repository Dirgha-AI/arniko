package fixtures;

import javax.persistence.EntityManager;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Query extends HttpServlet {
    private EntityManager entityManager;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        // The query comes from an annotation, and the request value is bound.
        String name = request.getParameter("name");
        entityManager.createNamedQuery("User.byName").setParameter("name", name).getResultList();
    }
}
