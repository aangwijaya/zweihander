const rows = await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`);
