-- Run this script in Oracle SQL Developer as SYSTEM, using Run Script (F5).
-- SQL Developer prompts for the application password without echoing it.
-- Use a newly generated password and store it only in the Kubernetes Secret.
ACCEPT app_password CHAR PROMPT 'Set a unique PROCUREMENT_APP password: ' HIDE

CREATE USER PROCUREMENT_APP
  IDENTIFIED BY "&&app_password"
  DEFAULT TABLESPACE USERS
  TEMPORARY TABLESPACE TEMP
  QUOTA 500M ON USERS;

GRANT CREATE SESSION, CREATE TABLE, CREATE SEQUENCE TO PROCUREMENT_APP;

UNDEFINE app_password
