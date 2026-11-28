import java.sql.Connection;
import java.sql.PreparedStatement;
import javax.servlet.http.HttpServletRequest;

public class Orders {
  private final Connection conn;

  public Orders(Connection conn) { this.conn = conn; }

  String run(HttpServletRequest request) throws Exception {
    String seat = request.getParameter("seat");
    return fetch(seat);
  }

  private String fetch(String seat) throws Exception {
    PreparedStatement stmt = conn.prepareStatement("SELECT * FROM orders WHERE seat = ?");
    stmt.setString(1, seat);
    return stmt.executeQuery().toString();
  }
}
