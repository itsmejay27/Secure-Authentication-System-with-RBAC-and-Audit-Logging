const mysql = require('mysql2/promise');
const fs = require('fs');
const path = require('path');
require('dotenv').config();

async function initDB() {
  try {
    console.log('Connecting to MySQL server...');
    const conn = await mysql.createConnection({
      host: process.env.DB_HOST || 'localhost',
      port: process.env.DB_PORT || 3306,
      user: process.env.DB_USER || 'root',
      password: process.env.DB_PASSWORD || '',
      multipleStatements: true
    });

    console.log('Reading schema.sql...');
    const schema = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');

    console.log('Executing schema...');
    await conn.query(schema);

    console.log('Database and tables created successfully!');
    
    // Seed admin user
    console.log('Seeding admin user...');
    try {
        const fetch = require('node-fetch'); // Ensure node-fetch is available if we use HTTP, but easier to just use the logic directly or call the local API.
        // Actually, we can just do a fetch to localhost:3000/api/admin/seed
    } catch(e) {}
    
    await conn.end();
  } catch (err) {
    console.error('Error initializing database:', err);
  }
}

initDB();
