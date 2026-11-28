package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.io.ObjectInputStream;

public class Session extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        // The request body is a JSON document, parsed by the schema in CartRequest.
        CartRequest cart = CartRequest.parse(request.getInputStream());
        request.getSession().setAttribute("cart", cart);
    }

    static final class CartRequest {
        static CartRequest parse(java.io.InputStream body) { return new CartRequest(); }
    }
}
