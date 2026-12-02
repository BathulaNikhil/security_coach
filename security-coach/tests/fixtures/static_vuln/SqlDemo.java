// INSECURE — do not use in production. Synthetic Java SQLi pattern for fixtures.
import java.sql.Statement;
import java.sql.SQLException;

public class SqlDemo {
    public void find(Statement st, String id) throws SQLException {
        // Pattern matched by static.java.sql_injection heuristic
        st.execute("SELECT * FROM users WHERE id = '" + id + "'");
    }

    public String buildOnly(String id) {
        return "SELECT * FROM users WHERE id = '" + id + "'";
    }
}
