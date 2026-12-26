const rows = await connection.raw("SELECT * FROM users WHERE id = " + id);
