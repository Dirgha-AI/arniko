import javax.servlet.http.HttpServletRequest;
import java.sql.Connection;
import java.sql.Statement;

public class SqlInjectionUnsafe {
    public void find(Connection connection, HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        Statement statement = connection.createStatement();
        statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
