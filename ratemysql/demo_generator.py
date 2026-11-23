"""Generator for a sample vulnerable project to test and demonstrate RateMySQL."""

from pathlib import Path


def create_demo_project(target_dir: str) -> Path:
    """Create a sample project folder with intentional SQL config & code vulnerabilities."""
    base = Path(target_dir).resolve()
    base.mkdir(parents=True, exist_ok=True)

    # 1. Vulnerable MySQL configuration file (my.cnf)
    my_cnf = """[mysqld]
user = mysql
port = 3306
bind-address = 0.0.0.0
local_infile = 1
secure_file_priv = ""
sql_mode = ""
default_authentication_plugin = mysql_native_password
"""
    (base / "my.cnf").write_text(my_cnf, encoding="utf-8")

    # 2. Vulnerable .env file
    env_content = """APP_ENV=production
DB_HOST=0.0.0.0
DB_PORT=3306
DB_USER=root
DB_PASSWORD=123456
DATABASE_URL=mysql://root:password@localhost:3306/shop_db?ssl-mode=DISABLED&allowMultiQueries=true
"""
    (base / ".env.example").write_text(env_content, encoding="utf-8")

    # 3. Vulnerable docker-compose.yml
    docker_compose = """version: '3.8'
services:
  db:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: root
      MYSQL_ALLOW_EMPTY_PASSWORD: "yes"
    ports:
      - "3306:3306"
"""
    (base / "docker-compose.yml").write_text(docker_compose, encoding="utf-8")

    # 4. Vulnerable init.sql schema & grants
    init_sql = """-- Sample Database Schema & Grants with vulnerabilities
CREATE USER 'app_user'@'%' IDENTIFIED BY '123456';
GRANT ALL PRIVILEGES ON *.* TO 'app_user'@'%' WITH GRANT OPTION;
GRANT FILE, SUPER ON *.* TO 'report_user'@'%';

INSERT INTO users (username, password_hash) VALUES ('admin', MD5('password123'));
"""
    (base / "init.sql").write_text(init_sql, encoding="utf-8")

    # 5. Vulnerable Python application code
    app_py = """import sqlite3
from sqlalchemy import create_engine

# Hardcoded credentials and SQL echo enabled in production
engine = create_engine("postgresql://postgres:secret@db.internal:5432/prod_db", echo=True)

def get_user_by_username(cursor, username: str):
    # Vulnerable to SQL Injection via f-string
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()

def delete_order(cursor, order_id: str):
    # Vulnerable to SQL Injection via string concatenation
    cursor.execute("DELETE FROM orders WHERE order_id = " + order_id)
"""
    (base / "app.py").write_text(app_py, encoding="utf-8")

    # 6. Vulnerable Node.js query snippet
    db_js = """const mysql = require('mysql2');

const connection = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: '',
  database: 'test',
  multiStatements: true,
  ssl: false
});

function findProduct(req, res) {
  const category = req.query.category;
  // Vulnerable template literal SQL query
  connection.query(`SELECT * FROM products WHERE category = '${category}'`, (err, results) => {
    res.json(results);
  });
}
"""
    (base / "db.js").write_text(db_js, encoding="utf-8")

    return base
