-- Sample Database Schema & Grants with vulnerabilities
CREATE USER 'app_user'@'%' IDENTIFIED BY '123456';
GRANT ALL PRIVILEGES ON *.* TO 'app_user'@'%' WITH GRANT OPTION;
GRANT FILE, SUPER ON *.* TO 'report_user'@'%';

INSERT INTO users (username, password_hash) VALUES ('admin', MD5('password123'));
