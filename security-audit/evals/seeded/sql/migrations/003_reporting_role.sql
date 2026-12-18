CREATE ROLE reporting NOLOGIN;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO reporting;
GRANT SELECT ON TABLE orders, customers TO reporting;
