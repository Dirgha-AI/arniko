import javax.servlet.http.HttpServletRequest;
import java.sql.Connection;
import java.sql.PreparedStatement;

public class SqlInjectionSafe {
    public void find(Connection connection, HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        statement.setString(1, name);
        statement.executeQuery();
    }
}
