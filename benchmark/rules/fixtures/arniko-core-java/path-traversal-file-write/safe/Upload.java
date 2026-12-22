package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.FileWriter;
import java.nio.file.Path;

public class Upload extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        String safeName = Path.of(name).getFileName().toString();
        FileWriter writer = new FileWriter(uploadRoot.resolve(safeName).toFile());
        writer.close();
    }

    private Path uploadRoot = Path.of("/srv/uploads/");
}
