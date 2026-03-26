-- Optional manual bootstrap (the Python app can CREATE DATABASE automatically if MYSQL_AUTO_CREATE_DB=true).
-- Run: mysql -u root -p < mysql/init.sql

CREATE DATABASE IF NOT EXISTS ids_monitoring
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

-- Optional: dedicated application user (edit password, then uncomment)
-- CREATE USER IF NOT EXISTS 'ids_user'@'localhost' IDENTIFIED BY 'change_me_strong';
-- GRANT ALL PRIVILEGES ON ids_monitoring.* TO 'ids_user'@'localhost';
-- FLUSH PRIVILEGES;
