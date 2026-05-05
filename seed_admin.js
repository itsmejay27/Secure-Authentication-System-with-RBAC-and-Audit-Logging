const mysql = require('mysql2/promise');
require('dotenv').config();
const { hashString, encrypt, deterministicEncrypt } = require('./cryptoUtils');

async function seedAdmin() {
  try {
    const conn = await mysql.createConnection({
      host: process.env.DB_HOST || 'localhost',
      port: process.env.DB_PORT || 3306,
      user: process.env.DB_USER || 'root',
      password: process.env.DB_PASSWORD || '',
      database: process.env.DB_NAME || 'secure_auth_db'
    });

    const encEmail = deterministicEncrypt('admin@system.local');
    const [existing] = await conn.execute('SELECT id FROM users WHERE email = ?', [encEmail]);
    if (existing.length > 0) {
      console.log('Admin account already exists.');
      await conn.end();
      return;
    }

    await conn.execute(
      `INSERT INTO users
         (full_name, email, password_hash, contact_number, address,
          birthdate, security_question, security_answer_hash, role)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'admin')`,
      [
        encrypt('System Administrator'),
        encEmail,
        await hashString('Admin@123456'),
        encrypt('00000000000'),
        encrypt('System Address'),
        encrypt('2000-01-01'),
        "What was the name of your first pet?",
        await hashString('admin'),
      ]
    );

    console.log('Admin seeded successfully! Email: admin@system.local | Password: Admin@123456');
    await conn.end();
  } catch (err) {
    console.error('Error seeding admin:', err);
  }
}

seedAdmin();
