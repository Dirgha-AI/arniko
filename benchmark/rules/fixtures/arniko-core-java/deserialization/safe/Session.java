package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.io.ObjectInputStream;

public class Session extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        ObjectInputStream stream = new ObjectInputStream(this.getClass().getResourceAsStream("/defaults/cart.bin"));
        Object restored = stream.readObject();
        request.getSession().setAttribute("cart", restored);
    }
}
