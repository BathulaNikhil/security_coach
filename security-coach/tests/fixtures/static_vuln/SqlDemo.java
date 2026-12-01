// INSECURE — do not use in production. Synthetic Java SQLi pattern for fixtures.
public class SqlDemo {
    public String find(String id) {
        return "SELECT * FROM users WHERE id = '" + id + "'";
    }
}
