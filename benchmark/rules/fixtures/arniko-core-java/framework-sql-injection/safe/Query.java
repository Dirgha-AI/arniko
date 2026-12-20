package fixtures;

import javax.persistence.EntityManager;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Query extends HttpServlet {
    private EntityManager entityManager;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        entityManager.createQuery("SELECT u FROM User u WHERE u.name = :name")
            .setParameter("name", name)
            .getResultList();
    }
}
