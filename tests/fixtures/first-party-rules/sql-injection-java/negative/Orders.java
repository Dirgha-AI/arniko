import java.sql.Connection;
import java.sql.Statement;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;

public class Orders {
  private final Connection conn;
  private static final Map<String, String> STATEMENTS = Map.of(
      "open", "SELECT * FROM orders WHERE state = 1",
      "closed", "SELECT * FROM orders WHERE state = 0");

  public Orders(Connection conn) { this.conn = conn; }

  String run(HttpServletRequest request) throws Exception {
    String kind = request.getParameter("state");
    return fetch(kind);
  }

  private String fetch(String kind) throws Exception {
    Statement stmt = conn.createStatement();
    return stmt.executeQuery(STATEMENTS.get(kind)).toString();
  }
}
