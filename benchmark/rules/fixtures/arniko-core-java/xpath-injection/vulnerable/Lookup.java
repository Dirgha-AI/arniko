package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;

public class Lookup extends HttpServlet {
    private Document directory;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expression = "//user[name='" + name + "']/email";
        String email = xpath.evaluate(expression, directory);
        response.getWriter().println("lookup complete");
    }
}
