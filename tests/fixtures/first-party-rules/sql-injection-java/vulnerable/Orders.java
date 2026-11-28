import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class Orders {
  private final Connection conn;

  public Orders(Connection conn) { this.conn = conn; }

  String run(HttpServletRequest request) throws Exception {
    String seat = request.getParameter("seat");
    return fetch(seat);
  }

  private String fetch(String seat) throws Exception {
    Statement stmt = conn.createStatement();
    return stmt.executeQuery("SELECT * FROM orders WHERE seat = '" + seat + "'").toString();
  }
}
