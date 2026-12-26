const rows = await db.query(sql`SELECT * FROM users WHERE id = ${id}`);
