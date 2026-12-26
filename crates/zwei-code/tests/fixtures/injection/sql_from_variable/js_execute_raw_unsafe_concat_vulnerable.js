const count = await prisma.$executeRawUnsafe("DELETE FROM users WHERE id = " + id);
