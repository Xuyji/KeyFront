package media.drm.store;

import org.h2.jdbcx.JdbcConnectionPool;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Small JDBC helper over a pooled H2 database in PostgreSQL mode. */
public final class Db implements AutoCloseable {
    @FunctionalInterface
    public interface Row<T> {
        T map(ResultSet rs) throws SQLException;
    }

    public static final class DbException extends RuntimeException {
        public DbException(SQLException e) {
            super(e.getMessage(), e);
        }

        public boolean isConstraintViolation() {
            return getCause() instanceof java.sql.SQLIntegrityConstraintViolationException;
        }
    }

    private final JdbcConnectionPool pool;

    private Db(JdbcConnectionPool pool) {
        this.pool = pool;
    }

    public static Db inMemory() {
        JdbcConnectionPool pool = JdbcConnectionPool.create(
                "jdbc:h2:mem:keyfront-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1;MODE=PostgreSQL", "sa", "");
        pool.setMaxConnections(64);
        Db db = new Db(pool);
        db.script("/schema.sql");
        return db;
    }

    public <T> List<T> query(String sql, Row<T> row, Object... args) {
        try (Connection c = pool.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            bind(ps, args);
            try (ResultSet rs = ps.executeQuery()) {
                List<T> out = new ArrayList<>();
                while (rs.next()) out.add(row.map(rs));
                return out;
            }
        } catch (SQLException e) {
            throw new DbException(e);
        }
    }

    public <T> T one(String sql, Row<T> row, Object... args) {
        List<T> rows = query(sql, row, args);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public int update(String sql, Object... args) {
        try (Connection c = pool.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            bind(ps, args);
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new DbException(e);
        }
    }

    private static void bind(PreparedStatement ps, Object[] args) throws SQLException {
        for (int i = 0; i < args.length; i++) ps.setObject(i + 1, args[i]);
    }

    private void script(String resource) {
        String sql;
        try (InputStream in = Db.class.getResourceAsStream(resource)) {
            if (in == null) throw new IllegalStateException("missing " + resource);
            sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        try (Connection c = pool.getConnection(); Statement st = c.createStatement()) {
            // shortcut: strips every "--" to end of line, so the script must not use "--" inside string literals
            for (String stmt : sql.replaceAll("--[^\\n]*", "").split(";")) {
                String s = stmt.trim();
                if (!s.isEmpty()) st.execute(s);
            }
        } catch (SQLException e) {
            throw new DbException(e);
        }
    }

    @Override
    public void close() {
        try (Connection c = pool.getConnection(); Statement st = c.createStatement()) {
            st.execute("SHUTDOWN"); // drops the in-memory database (DB_CLOSE_DELAY=-1 otherwise keeps it)
        } catch (SQLException ignored) {
            // already closed
        }
        pool.dispose();
    }
}
